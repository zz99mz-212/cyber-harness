#pragma once

#include "cyber/core.hpp"
#include "cyber/kg.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::cognitive {

inline constexpr int32_t  kOneQ16        = 65536;
inline constexpr uint32_t kLatentDim     = 16;
inline constexpr uint32_t kNumFamilies   = 15;
inline constexpr uint32_t kNumChannels   = 30; // 15 families x 2 directions
inline constexpr uint32_t kFwhtLanes     = 256;
inline constexpr uint32_t kNumRelations  = 139; // 129 base + 10 HPC-control

/* ============================================================================
 * Runtime AVX2 attestation + dispatch accounting
 *
 * `-mavx2` only says the compiler may emit AVX2; it does not prove the host
 * supports it. avx2_attested() checks CPUID leaf 7 EBX bit 5 (AVX2) together
 * with OSXSAVE and XCR0 YMM/SSE state, so a kernel never executes vector code
 * on a host (or OS) that cannot run it.
 *
 * Every kernel entry point records what actually ran. A "nominal AVX2 twin"
 * that delegates to scalar is recorded as a fallback, never as AVX2.
 * ========================================================================== */

bool avx2_attested() noexcept;

struct KernelDispatchCounters {
    uint64_t scalar_calls       = 0;
    uint64_t avx2_calls         = 0;
    uint64_t avx2_fallback_calls = 0;
    /* Plan 22 §5 rung extension. Values are appended so existing aggregate
     * initialization and named-field access keep working unchanged. */
    uint64_t sse42_calls        = 0;
    uint64_t avx2_fma_calls     = 0;
    uint64_t avx512_calls       = 0;
    uint32_t rung_selected     = 0; /* cyber::hardware::IsaRung value */
    uint32_t hardware_rung_selected = 0; /* rung chosen from detected caps */
};

/* Process-wide snapshot / reset of the dispatch counters. */
KernelDispatchCounters dispatch_counters() noexcept;
void                   reset_dispatch_counters() noexcept;

/* Kernels whose run_avx2 entry point is intentionally scalar-authoritative:
 * the scalar implementation is the reference, so the AVX2 entry point returns
 * it verbatim and only bumps avx2_fallback_calls. Keeping the list explicit
 * means no silent twin can hide. */
inline constexpr std::array<std::string_view, 5> kScalarAuthoritativeKernels = {
    std::string_view{"ControlFlowMPNN::run_avx2"},
    std::string_view{"QualifierGatedMPNN::run_avx2"},
    std::string_view{"CacheLadderTopologyMPNN::run_avx2"},
    std::string_view{"Simplicial2SimplexMPNN::run_avx2"},
    std::string_view{"SettlementFixpointMPNN::run_avx2"},
};

inline bool is_scalar_authoritative(std::string_view kernel) noexcept {
    for (std::string_view k : kScalarAuthoritativeKernels) {
        if (k == kernel) return true;
    }
    return false;
}

/* Compact CSR graph view passed to GNN kernels */
struct CsrGraphView {
    uint32_t                     num_nodes = 0;
    std::vector<uint32_t>        row_offsets;
    std::vector<uint32_t>        col_indices;
    std::vector<uint8_t>         edge_family; // 0..14
    std::vector<uint8_t>         edge_dir;    // 0 = forward, 1 = reverse
};

/* ============================================================================
 * Bounded multi-hop path discovery (Plan 30 P8 / REQ-30-27)
 *
 * Enumerates simple directed paths src -> dst with min_hops <= hops <=
 * max_hops. A node never repeats inside a path, so a cycle cannot expand
 * forever; max_hops is a second, hard depth bound. Identical node sequences
 * (possible with parallel edges in the CSR) are reported exactly once.
 * A missing edge simply yields no path.
 * ========================================================================== */

struct MultiHopPath {
    std::vector<uint32_t> nodes; // src .. dst inclusive
};

struct MultiHopPathResult {
    std::vector<MultiHopPath> paths;
    uint32_t expansions = 0;     // neighbour examinations
    bool     truncated  = false; // max_paths reached before exhaustion
    bool     bounded    = true;  // depth/visited pruning was in effect
};

MultiHopPathResult discover_paths_bounded(const CsrGraphView& graph,
                                          uint32_t src,
                                          uint32_t dst,
                                          uint32_t min_hops,
                                          uint32_t max_hops,
                                          uint32_t max_paths = 64);


/* ============================================================================
 * 1. MetaGNN (3-hop Q16, 16-dim latent, 5 heads, integer BPTT with L2 >>12)
 * ========================================================================== */

struct MetaGnnHeadOutput {
    int32_t p_seal_q16              = 0;
    int32_t blast_risk_q16          = 0;
    int32_t frontier_roi_q16        = 0;
    int32_t sabotage_hotspot_q16    = 0;
    int32_t root_cause_rank_q16     = 0;
    int32_t epistemic_uncert_q16    = 0;
};

struct MetaGnnOutput {
    std::vector<std::array<int32_t, kLatentDim>> embeddings;
    std::vector<MetaGnnHeadOutput>               heads;
    double                                       rank_displacement = 0.0;
};

/* Float mirror of the 3-hop latent propagation. The Q16 path above is the
 * production path; this float path exists so the vector reduction can be
 * checked against an independent long-double oracle with an explicit ULP
 * tolerance (the integer path is checked for exact equality instead).
 * Aggregation is over neighbours sorted by (node, family, direction), so the
 * result is independent of CSR edge order and of how edges are partitioned
 * across workers. */
struct MetaGnnFloatOutput {
    std::vector<std::array<float, kLatentDim>> embeddings;
};

class MetaGNN {
public:
    explicit MetaGNN(uint64_t seed = 0xC1BE2026ULL);

    MetaGnnOutput forward_avx2(const CsrGraphView& graph,
                               const std::vector<std::array<int32_t, kLatentDim>>& node_features) const;
    MetaGnnOutput forward_scalar(const CsrGraphView& graph,
                                 const std::vector<std::array<int32_t, kLatentDim>>& node_features) const;

    MetaGnnFloatOutput forward_float_avx2(
        const CsrGraphView& graph,
        const std::vector<std::array<float, kLatentDim>>& node_features) const;
    MetaGnnFloatOutput forward_float_scalar(
        const CsrGraphView& graph,
        const std::vector<std::array<float, kLatentDim>>& node_features) const;

    // Integer BPTT step with L2 weight shrinkage (w -= w >> 12); returns Q16 MSE loss
    int64_t train_step_avx2(const CsrGraphView& graph,
                            const std::vector<std::array<int32_t, kLatentDim>>& node_features,
                            const std::vector<int32_t>& target_p_seal_q16,
                            int32_t lr_shift = 6);
    int64_t train_step_scalar(const CsrGraphView& graph,
                              const std::vector<std::array<int32_t, kLatentDim>>& node_features,
                              const std::vector<int32_t>& target_p_seal_q16,
                              int32_t lr_shift = 6);

    // Parameterized width W in {1, 2, 4, 8, 16} linear propagation for CW_SCALAR_AVX2_DRIFT fuzzing
    void propagate_width_avx2(const int32_t* x_in, const int32_t* weights, int32_t* y_out,
                              uint32_t num_rows, uint32_t width) const noexcept;
    void propagate_width_scalar(const int32_t* x_in, const int32_t* weights, int32_t* y_out,
                                uint32_t num_rows, uint32_t width) const noexcept;

    // Accessors for parity verification
    const std::array<int32_t, kLatentDim * kLatentDim>& w_self() const noexcept { return w_self_; }
    const std::array<int32_t, kNumChannels * kLatentDim>& w_chan() const noexcept { return w_chan_; }
    const std::array<int32_t, 5 * kLatentDim>& w_heads() const noexcept { return w_heads_; }

private:
    std::array<int32_t, kLatentDim * kLatentDim> w_self_{};
    std::array<int32_t, kNumChannels * kLatentDim> w_chan_{};
    std::array<int32_t, 5 * kLatentDim>          w_heads_{};
    std::array<int32_t, 5>                       b_heads_{};
};

/* ============================================================================
 * 2. ControlFlowMPNN (Kahn topo sort + GNN salience)
 * ========================================================================== */

struct ControlFlowResult {
    std::vector<uint32_t> topo_order;
    std::vector<int32_t>  control_rank_q16;
    std::vector<uint32_t> bar_movers;
    bool                  has_cycle = false;
};

class ControlFlowMPNN {
public:
    ControlFlowResult run_avx2(const CsrGraphView& graph,
                               const std::vector<int32_t>& salience_q16,
                               uint32_t top_k_movers = 5) const;
    ControlFlowResult run_scalar(const CsrGraphView& graph,
                                 const std::vector<int32_t>& salience_q16,
                                 uint32_t top_k_movers = 5) const;
};

/* ============================================================================
 * 3. QualifierGatedMPNN (dual blind_acc vs guarded_acc, NODATA->GREEN trap)
 * ========================================================================== */

enum class EvidenceState : uint8_t {
    Green  = 0,
    Amber  = 1,
    Red    = 2,
    NoData = 3
};

struct QualifierGatedResult {
    std::vector<int32_t>       blind_acc_q16;
    std::vector<int32_t>       guarded_acc_q16;
    std::vector<EvidenceState> final_state;
    std::vector<bool>          blind_facade_flag;
    std::vector<bool>          poison_leak_flag;
    bool                       any_blind_facade = false;
    bool                       any_poison_leak  = false;
};

class QualifierGatedMPNN {
public:
    QualifierGatedResult run_avx2(const CsrGraphView& graph,
                                  const std::vector<EvidenceState>& node_states) const;
    QualifierGatedResult run_scalar(const CsrGraphView& graph,
                                    const std::vector<EvidenceState>& node_states) const;
};

/* ============================================================================
 * 4. CacheLadderTopologyMPNN (real /sys/devices/system/cpu/cpu0/cache)
 * ========================================================================== */

enum class CacheTier : uint8_t {
    L1D     = 0,
    L2      = 1,
    L3      = 2,
    DRAM    = 3,
    STORAGE = 4
};

struct CacheGeometry {
    uint64_t l1d_bytes = 32768;
    uint64_t l2_bytes  = 262144;
    uint64_t l3_bytes  = 8388608;
    bool     from_sysfs = false;
};

struct CacheLadderResult {
    CacheGeometry          geometry;
    std::vector<CacheTier> node_tiers;
    std::vector<int32_t>   read_amp_cap_q16;
};

class CacheLadderTopologyMPNN {
public:
    static CacheGeometry probe_sysfs_cache_geometry();

    CacheLadderResult run_avx2(const CsrGraphView& graph,
                               const std::vector<uint64_t>& working_set_bytes) const;
    CacheLadderResult run_scalar(const CsrGraphView& graph,
                                 const std::vector<uint64_t>& working_set_bytes) const;
};

/* ============================================================================
 * 5. TemporalStalenessMPNN, 6. Simplicial2SimplexMPNN, 7. SettlementFixpointMPNN
 * ========================================================================== */

struct TemporalStalenessResult {
    std::vector<int32_t> propagated_age_q16;
    std::vector<bool>    stale_flag;
};

class TemporalStalenessMPNN {
public:
    TemporalStalenessResult run_avx2(const CsrGraphView& graph,
                                     const std::vector<int32_t>& age_q16,
                                     int32_t half_life_decay_q16 = 46341,
                                     int32_t stale_threshold_q16 = kOneQ16) const;
    TemporalStalenessResult run_scalar(const CsrGraphView& graph,
                                       const std::vector<int32_t>& age_q16,
                                       int32_t half_life_decay_q16 = 46341,
                                       int32_t stale_threshold_q16 = kOneQ16) const;
};

struct SimplicialResult {
    std::vector<int32_t> coherence_q16;
    uint32_t             contradiction_count = 0;
    uint32_t             cyclic_back_edges   = 0;
};

class Simplicial2SimplexMPNN {
public:
    SimplicialResult run_avx2(const CsrGraphView& graph,
                              const std::vector<int32_t>& edge_polarity_q16) const;
    SimplicialResult run_scalar(const CsrGraphView& graph,
                                const std::vector<int32_t>& edge_polarity_q16) const;
};

struct SettlementResult {
    std::vector<int32_t> settled_q16;
    std::vector<int32_t> residuals_q16;
    int32_t              max_residual_q16 = 0;
    bool                 converged        = false;
};

class SettlementFixpointMPNN {
public:
    SettlementResult run_avx2(const CsrGraphView& graph,
                              const std::vector<int32_t>& init_q16,
                              uint32_t steps = 16,
                              int32_t damping_q16 = 32768) const;
    SettlementResult run_scalar(const CsrGraphView& graph,
                                const std::vector<int32_t>& init_q16,
                                uint32_t steps = 16,
                                int32_t damping_q16 = 32768) const;
};

/* ============================================================================
 * 8. FWHTDebyeFieldMPNN (256-lane AVX2 integer Walsh-Hadamard + 8-tap Debye)
 * ========================================================================== */

struct DebyeFieldResult {
    std::array<int32_t, kFwhtLanes> transformed{};
    std::array<int32_t, kFwhtLanes> potential_q16{};
    bool                            involution_exact = false;
};

class FWHTDebyeFieldMPNN {
public:
    static void fwht256_avx2(int32_t* data) noexcept;
    static void fwht256_scalar(int32_t* data) noexcept;

    // Batch of W vectors (W in {1, 2, 4, 8, 16}), each 256 lanes
    static void fwht256_batch_avx2(int32_t* data, uint32_t width) noexcept;
    static void fwht256_batch_scalar(int32_t* data, uint32_t width) noexcept;

    static DebyeFieldResult run_avx2(const std::array<int32_t, kFwhtLanes>& input,
                                     const std::array<int32_t, 8>& debye_taps_q16) noexcept;
    static DebyeFieldResult run_scalar(const std::array<int32_t, kFwhtLanes>& input,
                                       const std::array<int32_t, 8>& debye_taps_q16) noexcept;
};

/* Batch Q16 Personalized PageRank across W seed columns (W in {1,2,4,8,16}) */
void ppr_batch_q16_avx2(const CsrGraphView& graph, const uint32_t* seeds, uint32_t width,
                        uint32_t iterations, int32_t alpha_q16, int32_t* out_ranks);
void ppr_batch_q16_scalar(const CsrGraphView& graph, const uint32_t* seeds, uint32_t width,
                          uint32_t iterations, int32_t alpha_q16, int32_t* out_ranks);

/* ============================================================================
 * 139-Relation Bitboard Algebra & Non-CoT Deterministic Engines
 * ========================================================================== */

struct alignas(8) Bitboard139 {
    uint64_t w[3] = {0, 0, 0};

    constexpr void set(uint16_t bit) noexcept {
        if (bit < kNumRelations) w[bit >> 6] |= (1ULL << (bit & 63u));
    }
    constexpr bool test(uint16_t bit) const noexcept {
        return (bit < kNumRelations) && ((w[bit >> 6] & (1ULL << (bit & 63u))) != 0ULL);
    }
    constexpr bool empty() const noexcept {
        return (w[0] | w[1] | w[2]) == 0ULL;
    }
    constexpr Bitboard139 operator|(const Bitboard139& o) const noexcept {
        return {{w[0] | o.w[0], w[1] | o.w[1], w[2] | o.w[2]}};
    }
    constexpr Bitboard139 operator&(const Bitboard139& o) const noexcept {
        return {{w[0] & o.w[0], w[1] & o.w[1], w[2] & o.w[2]}};
    }
    constexpr bool operator==(const Bitboard139& o) const noexcept {
        return w[0] == o.w[0] && w[1] == o.w[1] && w[2] == o.w[2];
    }
    uint32_t popcount() const noexcept;
};

enum class ReasoningMode : uint8_t {
    INTERVENE      = 0,
    COUNTERFACTUAL = 1,
    ABDUCT         = 2,
    ANALOGY        = 3,
    INHERIT        = 4,
    CROSS_FAMILY   = 5,
    DEDUCE         = 6,
    TEMPORAL       = 7
};

struct RelationMeta {
    uint16_t            id = 0;
    std::string         name;
    kg::RelationFamily  family = kg::RelationFamily::Structural;
    bool                is_hpc_control = false;
    bool                is_transitive  = false;
    uint16_t            inverse_id     = 0;
};

struct CertifiedProof {
    ReasoningMode            mode = ReasoningMode::DEDUCE;
    bool                     valid = false;
    Bitboard139              derived_relations{};
    std::vector<std::string> proof_steps;
    std::string              sha256_pin;
};

/* Rejects forbidden CoT keys: "chain_of_thought", "tokens", "completion" */
bool validate_non_cot_payload(std::string_view payload, std::string* offending_key = nullptr);

class RelationAlgebra139 {
public:
    RelationAlgebra139();

    std::optional<uint16_t> find_relation(std::string_view name) const;
    const RelationMeta&     meta(uint16_t id) const { return relations_[id]; }
    size_t                  relation_count() const noexcept { return relations_.size(); }
    size_t                  hpc_control_count() const noexcept;

    // Flat 139 x 139 bitboard composition
    Bitboard139 compose_pair(uint16_t r1, uint16_t r2) const noexcept;
    Bitboard139 compose_sets(const Bitboard139& a, const Bitboard139& b) const noexcept;

    // 8 Certified Reasoning Modes
    CertifiedProof reason_intervene(uint32_t intervened_node, uint32_t target_node,
                                    const std::vector<std::tuple<uint32_t, uint32_t, uint16_t>>& edges) const;
    CertifiedProof reason_counterfactual(int64_t factual_x, int64_t factual_y,
                                         int64_t intervened_x, int64_t slope) const;
    CertifiedProof reason_abduct(const std::vector<std::vector<uint32_t>>& conflict_sets) const;
    CertifiedProof reason_analogy(uint16_t src_rel, uint16_t target_rel, uint32_t hop_depth) const;
    CertifiedProof reason_inherit(const std::vector<std::string>& class_chain,
                                  const std::unordered_map<std::string, std::string>& props,
                                  const std::string& query_key) const;
    CertifiedProof reason_cross_family(uint16_t rel_a, uint16_t rel_b) const;
    CertifiedProof reason_deduce(const Bitboard139& ab, const Bitboard139& bc) const;
    CertifiedProof reason_temporal(uint16_t allen_ab, uint16_t allen_bc) const;

private:
    std::array<RelationMeta, kNumRelations>                    relations_{};
    std::unordered_map<std::string, uint16_t>                  name_to_id_;
    alignas(64) std::array<std::array<Bitboard139, kNumRelations>, kNumRelations> comp_table_{};
};

/* ============================================================================
 * Deterministic Engines: Allen Interval Algebra, Rational Unit Algebra,
 * Truth Maintenance System (JTMS), Conformal Calibration
 * ========================================================================== */

enum AllenRel : uint16_t {
    ALLEN_BEFORE       = 1u << 0,
    ALLEN_AFTER        = 1u << 1,
    ALLEN_MEETS        = 1u << 2,
    ALLEN_MET_BY       = 1u << 3,
    ALLEN_OVERLAPS     = 1u << 4,
    ALLEN_OVERLAPPED_BY= 1u << 5,
    ALLEN_STARTS       = 1u << 6,
    ALLEN_STARTED_BY   = 1u << 7,
    ALLEN_DURING       = 1u << 8,
    ALLEN_CONTAINS     = 1u << 9,
    ALLEN_FINISHES     = 1u << 10,
    ALLEN_FINISHED_BY  = 1u << 11,
    ALLEN_EQUALS       = 1u << 12,
    ALLEN_ALL          = (1u << 13) - 1u
};

class AllenIntervalAlgebra {
public:
    static uint16_t inverse(uint16_t mask) noexcept;
    static uint16_t compose(uint16_t ab, uint16_t bc) noexcept;
    static uint16_t classify(int64_t a_start, int64_t a_end, int64_t b_start, int64_t b_end) noexcept;
};

struct SiDimension {
    int8_t mass   = 0; // kg
    int8_t length = 0; // m
    int8_t time   = 0; // s
    int8_t current= 0; // A
    int8_t temp   = 0; // K

    constexpr bool operator==(const SiDimension& o) const noexcept = default;
    constexpr SiDimension operator+(const SiDimension& o) const noexcept {
        return {int8_t(mass + o.mass), int8_t(length + o.length), int8_t(time + o.time),
                int8_t(current + o.current), int8_t(temp + o.temp)};
    }
    constexpr SiDimension operator-(const SiDimension& o) const noexcept {
        return {int8_t(mass - o.mass), int8_t(length - o.length), int8_t(time - o.time),
                int8_t(current - o.current), int8_t(temp - o.temp)};
    }
};

class RationalQuantity {
public:
    RationalQuantity(int64_t num = 0, int64_t den = 1, SiDimension dim = {});

    int64_t     num() const noexcept { return num_; }
    int64_t     den() const noexcept { return den_; }
    SiDimension dim() const noexcept { return dim_; }
    double      to_double() const noexcept { return static_cast<double>(num_) / static_cast<double>(den_); }

    std::optional<RationalQuantity> add(const RationalQuantity& o) const noexcept;
    std::optional<RationalQuantity> sub(const RationalQuantity& o) const noexcept;
    RationalQuantity                mul(const RationalQuantity& o) const noexcept;
    std::optional<RationalQuantity> div(const RationalQuantity& o) const noexcept;

private:
    int64_t     num_ = 0;
    int64_t     den_ = 1;
    SiDimension dim_{};
    void normalize() noexcept;
};

class TruthMaintenanceSystem {
public:
    struct Justification {
        uint32_t              consequent = 0;
        std::vector<uint32_t> in_list;
        std::vector<uint32_t> out_list;
    };

    uint32_t add_node(std::string name, bool is_premise = false);
    void     set_premise(uint32_t id, bool active);
    void     add_justification(uint32_t consequent, std::vector<uint32_t> in_list,
                               std::vector<uint32_t> out_list = {});
    void     add_nogood(std::vector<uint32_t> conflicting_nodes);

    void     propagate();
    bool     is_in(uint32_t id) const noexcept;
    bool     has_contradiction() const noexcept { return contradiction_; }

private:
    struct Node {
        std::string name;
        bool        is_premise = false;
        bool        in_label   = false;
    };
    std::vector<Node>                  nodes_;
    std::vector<Justification>         justifications_;
    std::vector<std::vector<uint32_t>> nogoods_;
    bool                               contradiction_ = false;
};

struct ConformalInterval {
    double lower    = 0.0;
    double upper    = 0.0;
    double quantile = 0.0;
};

class ConformalCalibrator {
public:
    explicit ConformalCalibrator(double alpha = 0.1);
    void              calibrate(const std::vector<double>& nonconformity_scores);
    double            quantile() const noexcept { return q_hat_; }
    ConformalInterval predict(double point_estimate) const noexcept;
    double            empirical_coverage(const std::vector<double>& y_true,
                                         const std::vector<double>& y_pred) const noexcept;

private:
    double alpha_ = 0.1;
    double q_hat_ = 0.0;
};

} // namespace cyber::cognitive

/* ============================================================================
 * Binary HDC hypervectors + Modern Hopfield top-k retrieval
 *
 * Recon R29 (Anvil) transfers A11 (binary hyperdimensional computing) and
 * A12 (Modern Hopfield retrieval). Both are integer/float AVX2 kernels that
 * extend this cognitive plane next to FWHT / PPR.
 *
 * Every AVX2 entry point has an exact scalar twin (`*_scalar`). The AVX2 and
 * scalar results are bit-identical for the binary operations and within 1e-6
 * for the f64 dot product. `avx2_attested()` gates the vector path; a host
 * without AVX2 runs the scalar oracle and is recorded as a fallback, never as
 * AVX2.
 * ========================================================================== */

namespace cyber::hdc {

/* 8192-bit binary hypervector (1024 bytes, 128 x uint64_t). */
inline constexpr size_t kHvBits = 8192;

struct Hv {
    static constexpr size_t kBits  = kHvBits;
    static constexpr size_t kWords = kBits / 64;
    std::array<uint64_t, kWords> words{};
    bool operator==(const Hv&) const noexcept = default;
};

/* HDC-local dispatch accounting. Kept separate from
 * cyber::cognitive::KernelDispatchCounters because the counters there are
 * owned by gnn_avx2.cpp. */
struct HdcDispatchCounters {
    uint64_t scalar_calls        = 0;
    uint64_t avx2_calls          = 0;
    uint64_t avx2_fallback_calls = 0;
};
HdcDispatchCounters hdc_dispatch_counters() noexcept;
void                reset_hdc_dispatch_counters() noexcept;

/* Binding: bitwise XOR (self-inverse, commutative). */
Hv bind(const Hv& a, const Hv& b) noexcept;
Hv bind_scalar(const Hv& a, const Hv& b) noexcept;

/* Bundling: per-bit majority over the input set.
 *
 * Tie rule (documented, deterministic): when exactly half of the inputs have
 * a bit set (even n), the bit resolves to 0. Formally bit = (ones > zeros).
 * An empty input has no majority: it returns the zero hypervector, which
 * callers must treat as NODATA (absence), never as a real bundle. */
Hv bundle_majority(const std::vector<Hv>& inputs);
Hv bundle_majority_scalar(const std::vector<Hv>& inputs);

/* Permutation: cyclic left rotation of the 8192-bit string by `shift` bits.
 * out bit j = in bit (j - shift mod kBits). Bijective; the inverse is
 * permute(v, kBits - (shift mod kBits)). */
Hv permute(const Hv& v, size_t shift) noexcept;
Hv permute_scalar(const Hv& v, size_t shift) noexcept;

/* Hamming distance in [0, kBits]. */
uint32_t hamming(const Hv& a, const Hv& b) noexcept;
uint32_t hamming_scalar(const Hv& a, const Hv& b) noexcept;

/* similarity = 1 - hamming/kBits, in [0, 1]. */
double similarity(const Hv& a, const Hv& b) noexcept;

/* f64-accumulated dot product (AVX2 path accumulates in double lanes). */
double dot_f64(const float* a, const float* b, size_t n) noexcept;
double dot_f64_scalar(const float* a, const float* b, size_t n) noexcept;

struct HopfieldConfig {
    double beta  = 8.0;
    size_t top_k = 4;
};

/* Modern Hopfield (Ramsauer-style) retrieval.
 *
 * Scores s_i = beta * <pattern_i, query>. Probabilities are softmax(s) computed
 * with the max-subtraction log-sum-exp trick for numerical stability. Returns
 * the indices of the top `top_k` patterns ordered by descending probability,
 * ties broken by ascending index (deterministic).
 *
 * Dimension handling: a pattern whose length differs from the query gets
 * score -inf (NODATA for that pattern). If every pattern is NODATA, or there
 * are no patterns, the result is empty.
 *
 * Capacity note: the theoretical capacity of a Modern Hopfield network is
 * exponential in the pattern dimension for well-separated patterns
 * (Ramsauer et al. 2020), but at a fixed beta and finite dimension crosstalk
 * degrades recall. No capacity advantage is claimed here; the measured table
 * in tests/test_hdc_kernels.cpp is the evidence. */
std::vector<size_t> hopfield_retrieve(const std::vector<std::vector<float>>& patterns,
                                     const std::vector<float>& query,
                                     const HopfieldConfig& config = {});

} // namespace cyber::hdc
