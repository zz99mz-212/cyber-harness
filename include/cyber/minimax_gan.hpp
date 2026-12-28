#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::minimax {

inline constexpr size_t kNodeFeatDim = 12;
inline constexpr size_t kBivectorDim = 66; // C(12, 2) antisymmetric exterior planes
inline constexpr size_t kNumDefectClasses = 7;
inline constexpr size_t kGnnHidden1 = 32;
inline constexpr size_t kGnnHidden2 = 16;
inline constexpr size_t kBivectorHidden = 16;
inline constexpr size_t kReadoutDim = kGnnHidden2 * 2 + kBivectorHidden; // 48
inline constexpr size_t kArchiveBinsPerAxis = 4;
inline constexpr size_t kArchiveCells = 64; // 4 x 4 x 4 CVT-MAP-Elites

enum class NodeRole : uint8_t {
    HEADER = 0,
    CLASS = 1,
    STRUCT = 2,
    FUNCTION = 3,
    FIELD = 4,
    LOOP = 5,
    SYSCALL = 6,
    ALLOC = 7,
};

enum class EdgeType : uint8_t {
    INCLUDES = 0,
    CONTAINS = 1,
    CALLS = 2,
    DATA_DEP = 3,
    MEM_LAYOUT = 4,
    PRIVILEGE_FLOW = 5,
    CONTROL_FLOW = 6,
};

enum class DefectClass : uint8_t {
    BENIGN = 0,
    CACHE_LINE_STRADDLE = 1,
    HOT_LOOP_ALLOC = 2,
    UNVECTORIZABLE_DEP = 3,
    SYSCALL_IN_LOOP = 4,
    HEADER_INCLUDE_BLOAT = 5,
    AUTHORITY_ESCALATION = 6,
};

struct FeatureIndex {
    static constexpr size_t kComputeIntensity = 0;
    static constexpr size_t kMemBwPressure = 1;
    static constexpr size_t kCacheStraddleRisk = 2;
    static constexpr size_t kIoSyscallDensity = 3;
    static constexpr size_t kAllocChurn = 4;
    static constexpr size_t kVecCoverage = 5;
    static constexpr size_t kBranchEntropy = 6;
    static constexpr size_t kIncludeFanout = 7;
    static constexpr size_t kCouplingCentrality = 8;
    static constexpr size_t kDefectDensity = 9;
    static constexpr size_t kAuthorityDistance = 10;
    static constexpr size_t kStaleness = 11;
};

const char* to_string(NodeRole role) noexcept;
const char* to_string(EdgeType type) noexcept;
const char* to_string(DefectClass dc) noexcept;

/* =========================================================================
 * 1. Graph Subgraph Sample Representation
 * ========================================================================= */
struct SubgraphNode {
    uint32_t                        id = 0;
    NodeRole                        role = NodeRole::FUNCTION;
    std::string                     symbol_name;
    std::array<float, kNodeFeatDim> features{};

    // Structural AST / memory-layout metadata verified by ExternalDefectOracle
    uint32_t byte_offset = 0;
    uint32_t byte_size = 0;
    uint32_t privilege_level = 0; // 0 = untrusted/user, 1 = guarded/internal, 2+ = privileged
    uint32_t loop_depth = 0;
};

struct SubgraphEdge {
    uint32_t src = 0;
    uint32_t dst = 0;
    EdgeType type = EdgeType::CALLS;
    float    weight = 1.0f;
};

struct GraphSubgraphSample {
    std::string                     sample_id;
    std::string                     source_origin;
    std::vector<SubgraphNode>       nodes;
    std::vector<SubgraphEdge>       edges;
    std::array<float, kBivectorDim> bivector{};
    bool                            bivector_computed = false;
    DefectClass                     label = DefectClass::BENIGN;

    bool is_defective() const noexcept { return label != DefectClass::BENIGN; }
};

std::array<float, kBivectorDim> compute_edge_bivector(const GraphSubgraphSample& sample) noexcept;
void refresh_bivector(GraphSubgraphSample& sample) noexcept;

/* =========================================================================
 * 2. External Ground-Truth Oracle (producer_plane != judge_plane)
 * ========================================================================= */
struct OracleVerdict {
    bool                     is_defective = false;
    DefectClass              detected_class = DefectClass::BENIGN;
    std::vector<DefectClass> all_detected_classes;
    std::string              structural_fingerprint; // 64-hex SHA-256
    std::string              cpp_reproducer;
    std::string              evidence_detail;
    double                   severity = 0.0;
};

class ExternalDefectOracle {
public:
    OracleVerdict judge(const GraphSubgraphSample& sample) const;
};

/* =========================================================================
 * 3. Online-Trained AVX2 GNN + 66-Bivector Discriminator
 * ========================================================================= */
struct DiscriminatorOutput {
    float                                 defect_logit = 0.0f;
    float                                 defect_prob = 0.5f;
    std::array<float, kNumDefectClasses>  class_logits{};
    std::array<float, kNumDefectClasses>  class_probs{};
    DefectClass                           predicted_class = DefectClass::BENIGN;
};

struct DiscriminatorHyperParams {
    float learning_rate = 0.025f;
    float momentum = 0.85f;
    float weight_decay = 1e-4f;
    float aux_class_weight = 0.35f;
    float grad_clip = 5.0f;
};

struct DiscriminatorParams {
    // Layer 1: 12 -> 32
    std::array<float, kGnnHidden1 * kNodeFeatDim> w1_self{};
    std::array<float, kGnnHidden1 * kNodeFeatDim> w1_neigh{};
    std::array<float, kGnnHidden1>                b1{};

    // Layer 2: 32 -> 16
    std::array<float, kGnnHidden2 * kGnnHidden1>  w2_self{};
    std::array<float, kGnnHidden2 * kGnnHidden1>  w2_neigh{};
    std::array<float, kGnnHidden2>                b2{};

    // Bivector head: 66 -> 16
    std::array<float, kBivectorHidden * kBivectorDim> w_bv{};
    std::array<float, kBivectorHidden>                b_bv{};

    // Binary classifier: 48 -> 1
    std::array<float, kReadoutDim> w_bin{};
    float                          b_bin = 0.0f;

    // Auxiliary 7-class head: 48 -> 7
    std::array<float, kNumDefectClasses * kReadoutDim> w_cls{};
    std::array<float, kNumDefectClasses>               b_cls{};
};

class AdversarialGnnDiscriminator {
public:
    explicit AdversarialGnnDiscriminator(uint64_t seed = 0x517CC1B727220A95ULL);

    void reset(uint64_t seed);

    DiscriminatorOutput forward_scalar(const GraphSubgraphSample& sample) const;
    DiscriminatorOutput forward_avx2(const GraphSubgraphSample& sample) const;

    // Computes exact analytical gradients and performs one SGD+Momentum+L2 step.
    // Returns total loss (BCE + aux_class_weight * CE) on this sample.
    double train_step(const GraphSubgraphSample& sample,
                      const DiscriminatorHyperParams& hp,
                      float sample_weight = 1.0f);

    // Mini-batch / epoch training over a slice of samples. Returns mean loss.
    double train_epoch(const std::vector<GraphSubgraphSample>& samples,
                       const std::vector<float>& weights,
                       const DiscriminatorHyperParams& hp,
                       uint64_t shuffle_seed);

    // Exposes exact loss & gradient computation for numerical gradient checking.
    double compute_loss_and_grads(const GraphSubgraphSample& sample,
                                  const DiscriminatorHyperParams& hp,
                                  DiscriminatorParams& grads,
                                  float sample_weight = 1.0f) const;

    double      weight_l2_norm() const noexcept;
    uint64_t    update_steps() const noexcept { return update_steps_; }
    std::string weights_sha256() const;

    const DiscriminatorParams& params() const noexcept { return params_; }
    DiscriminatorParams&       mutable_params() noexcept { return params_; }

private:
    DiscriminatorParams params_;
    DiscriminatorParams velocity_;
    uint64_t            update_steps_ = 0;

    void apply_sgd_step(const DiscriminatorParams& grads, const DiscriminatorHyperParams& hp);
};

/* =========================================================================
 * 4. Adversarial Generator with 64-Cell CVT-MAP-Elites Archive
 * ========================================================================= */
struct ArchiveElite {
    bool                 occupied = false;
    GraphSubgraphSample  sample;
    OracleVerdict        oracle_verdict;
    float                evasion_score = 0.0f; // 1.0f - disc_prob
    float                disc_prob = 1.0f;
    uint32_t             generation_discovered = 0;
    std::array<uint8_t, 3> behavior_bins{0, 0, 0};
};

struct GeneratorRoundStats {
    size_t candidates_proposed = 0;
    size_t oracle_valid_count = 0;
    size_t evasions_discovered = 0;
    size_t archive_insertions = 0;
    double evasion_rate = 0.0;
    size_t archive_occupied = 0;
    double archive_coverage = 0.0;
    std::vector<GraphSubgraphSample> newly_discovered_evasions;
};

class AdversarialSubgraphGenerator {
public:
    explicit AdversarialSubgraphGenerator(uint64_t seed = 0xA5A5A5A5DEADBEEFULL);

    void reset(uint64_t seed);

    static std::array<uint8_t, 3> compute_behavior_bins(const GraphSubgraphSample& sample) noexcept;
    static size_t behavior_cell_index(const std::array<uint8_t, 3>& bins) noexcept;

    // Re-score all occupied elites against the updated discriminator.
    void rescore_archive(const AdversarialGnnDiscriminator& disc);

    // Evolve candidates using structural mutations & elite crossover, verify via
    // ExternalDefectOracle, score against Discriminator, and update the 64-cell archive.
    GeneratorRoundStats evolve_round(uint32_t round_index,
                                     size_t num_candidates,
                                     float evasion_threshold,
                                     const std::vector<GraphSubgraphSample>& defect_seeds,
                                     const ExternalDefectOracle& oracle,
                                     const AdversarialGnnDiscriminator& disc);

    const std::array<ArchiveElite, kArchiveCells>& archive() const noexcept { return archive_; }
    size_t occupied_cells() const noexcept;
    double archive_coverage() const noexcept;
    std::vector<GraphSubgraphSample> collect_elites() const;

private:
    uint64_t                                rng_state_ = 0;
    uint64_t                                sample_counter_ = 0;
    std::array<ArchiveElite, kArchiveCells> archive_{};

    uint64_t next_u64() noexcept;
    float    next_float(float lo, float hi) noexcept;
    size_t   next_index(size_t bound) noexcept;

    GraphSubgraphSample mutate_sample(const GraphSubgraphSample& base, uint32_t round_index);
    GraphSubgraphSample crossover_samples(const GraphSubgraphSample& a,
                                          const GraphSubgraphSample& b,
                                          uint32_t round_index);

    void apply_decoy_padding(GraphSubgraphSample& s);
    void apply_multihop_indirection(GraphSubgraphSample& s);
    void apply_feature_camouflage(GraphSubgraphSample& s);
    void apply_edge_rewiring(GraphSubgraphSample& s);
};

/* =========================================================================
 * 5. Minimax Co-Evolution Engine & Structured Findings / Antibodies
 * ========================================================================= */
struct MinimaxGanConfig {
    uint32_t rounds = 8;
    uint32_t disc_epochs_per_round = 6;
    uint32_t gen_candidates_per_round = 96;
    uint32_t hardening_epochs_per_round = 4;
    float    learning_rate = 0.025f;
    float    momentum = 0.85f;
    float    weight_decay = 1e-4f;
    float    evasion_threshold = 0.50f;
    float    finding_confidence_threshold = 0.70f;
    uint64_t seed = 0xC0FFEE123456789BULL;
};

struct RoundMetrics {
    uint32_t round = 0;
    double   disc_loss = 0.0;
    double   gen_evasion_rate = 0.0;
    double   post_hardening_evasion_rate = 0.0;
    double   archive_coverage = 0.0;
    size_t   archive_occupied = 0;
    size_t   oracle_valid_generated = 0;
    size_t   evasions_discovered = 0;
    double   train_acc = 0.0;
    double   heldout_acc = 0.0;
    double   heldout_auroc = 0.0;
    double   heldout_f1 = 0.0;
    double   weight_l2_norm = 0.0;
};

struct MinimaxGanFinding {
    std::string finding_id;
    std::string kind; // "EVASION_BLIND_SPOT", "HIGH_CONFIDENCE_DEFECT", "LIVE_KG_DEFECT"
    std::string sample_id;
    DefectClass defect_class = DefectClass::BENIGN;
    float       discriminator_prob = 0.0f;
    bool        oracle_confirmed = false;
    std::string structural_fingerprint;
    std::string cpp_reproducer;
    std::string summary;
};

struct GraphAntibody {
    std::string                     antibody_id;
    DefectClass                     target_class = DefectClass::BENIGN;
    std::array<float, kNodeFeatDim> canonical_node_signature{};
    std::array<float, kBivectorDim> canonical_bivector_signature{};
    std::string                     mitigation_rule;
    std::string                     signature_sha256;
    uint32_t                        support_count = 0;
};

struct MinimaxGanReport {
    std::vector<RoundMetrics>      rounds;
    double                         initial_heldout_auroc = 0.0;
    double                         final_heldout_auroc = 0.0;
    double                         initial_heldout_f1 = 0.0;
    double                         final_heldout_f1 = 0.0;
    bool                           generalization_improved = false;
    size_t                         total_evasions_discovered = 0;
    size_t                         final_archive_occupied = 0;
    double                         final_archive_coverage = 0.0;
    std::string                    initial_weights_sha256;
    std::string                    final_weights_sha256;
    std::vector<MinimaxGanFinding> findings;
    std::vector<GraphAntibody>     antibodies;
};

struct EvalMetrics {
    double accuracy = 0.0;
    double auroc = 0.0;
    double f1 = 0.0;
    size_t tp = 0;
    size_t fp = 0;
    size_t tn = 0;
    size_t fn = 0;
};

EvalMetrics evaluate_discriminator(const AdversarialGnnDiscriminator& disc,
                                   const std::vector<GraphSubgraphSample>& dataset,
                                   float threshold = 0.5f);

class MinimaxGanEngine {
public:
    MinimaxGanEngine() = default;

    MinimaxGanReport run_coevolution(const MinimaxGanConfig& cfg,
                                     const std::vector<GraphSubgraphSample>& train_real,
                                     const std::vector<GraphSubgraphSample>& heldout_unseen);

    std::vector<MinimaxGanFinding> audit_real_subgraphs(
        const std::vector<GraphSubgraphSample>& live_subgraphs,
        float confidence_threshold = 0.65f) const;

    const AdversarialGnnDiscriminator& discriminator() const noexcept { return discriminator_; }
    const AdversarialSubgraphGenerator& generator() const noexcept { return generator_; }
    const ExternalDefectOracle& oracle() const noexcept { return oracle_; }

private:
    ExternalDefectOracle         oracle_;
    AdversarialGnnDiscriminator  discriminator_;
    AdversarialSubgraphGenerator generator_;
};

/* =========================================================================
 * 6. One-Dimensional Minimax Distribution Game (metrology characterisation)
 * =========================================================================
 * A self-contained min-max game whose value is a real distribution distance,
 * so the learning of the adversarial machinery can be measured independently
 * of its own loss.  The target is a synthetic 1-D law N(target_mean,
 * target_stddev); the generator is location-only,
 *
 *     G(z) = mu + target_stddev * z,     z ~ N(0, 1),
 *
 * and the critic is the 1-Lipschitz affine potential f(x) = w*x with
 * |w| <= 1 (the WGAN weight-clipping constraint).  The two players are
 *
 *     critic:    max_w  E_target[f(x)] - E_generated[f(x)]      (|w| <= 1)
 *     generator: min_mu -E_generated[f(G(z))]
 *
 * With |w| <= 1 the critic objective is exactly W1 for equal-scale laws, so
 * the measured W1 is the game value and not a proxy.  The generator is
 * deliberately location-only: a linear critic carries no scale signal in 1-D
 * by symmetry (E[z] = 0), so no scale claim is made or measured.
 *
 * The critic is re-optimised each round (critic_steps ascent steps from zero),
 * the generator takes one descent step.  With train == false the exact same
 * initial state and evaluation procedure run with zero updates: that is the
 * matched control, and it must NOT improve.
 */
double one_dim_wasserstein_1(const std::vector<double>& a, const std::vector<double>& b);

double one_dim_kl_histogram(const std::vector<double>& target,
                            const std::vector<double>& generated,
                            uint32_t bins = 64,
                            double lo = -6.0,
                            double hi = 6.0);

struct OneDimMinimaxConfig {
    uint32_t iterations = 200;
    uint32_t critic_steps_per_iter = 5;
    double   critic_lr = 0.5;
    double   generator_lr = 0.01;
    double   target_mean = 1.0;
    double   target_stddev = 1.0;
    double   init_mean = -0.5;
    size_t   batch_size = 256;
    uint32_t metric_samples = 512;
    uint64_t seed = 0x517CC1B727220A95ULL;
    /* false = matched control: identical initial state and metric schedule,
     * zero critic and generator updates. */
    bool     train = true;
    std::vector<uint32_t> checkpoints{0, 50, 200};
};

struct OneDimMinimaxPoint {
    uint32_t iteration = 0;
    double   w1 = 0.0;
    double   kl = 0.0;
    double   generator_mean = 0.0;
};

struct OneDimMinimaxReport {
    std::vector<OneDimMinimaxPoint> trajectory;
    double   w1_initial = 0.0;
    double   w1_final = 0.0;
    double   kl_initial = 0.0;
    double   kl_final = 0.0;
    uint32_t critic_updates = 0;
    uint32_t generator_updates = 0;
    double   final_generator_mean = 0.0;
    double   final_critic_weight = 0.0;
    /* True only when the final W1 is below 90 % of the initial W1: a strict
     * decrease is not enough to call a reduction meaningful. */
    bool     improved = false;
    /* "IMPROVED", "NO_IMPROVEMENT" or a typed "NODATA:<reason>". */
    std::string verdict;
};

OneDimMinimaxReport run_one_dim_minimax_gan(const OneDimMinimaxConfig& cfg);

} // namespace cyber::minimax
