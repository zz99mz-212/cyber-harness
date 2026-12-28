#pragma once

/* ============================================================================
 * embedding_retrieval_gate — opt-in, fail-closed production seam for the
 * Phase-2 embedding retrieval/compression/bridge mechanisms.
 *
 * New owned module (P2-E3). Classical deterministic CPU C++23 only; no
 * external dependencies (internal SHA-256). Default configuration is OFF and
 * every operation is an identity pass-through until explicitly enabled.
 *
 * When enabled, each component is sealed over its canonical serialized bytes:
 *   - rerank: logistic model over standardized dense+lexical features
 *   - hybrid_rrf: dense+lexical reciprocal-rank fusion
 *   - compression: centered sign-bit binary embedding index (packed Hamming)
 *   - prefix_bridge: affine/CCA-like source->target prefix map
 * Wrong dimensions, wrong sizes, non-finite inputs, tampered configs/payloads
 * and over-limit requests fail closed with typed NODATA:<reason> and no result.
 *
 * Registration/wiring notes (P2-E3): this module is compiled/tested in the
 * private P2-E3 build only. Promotion requires (separate lane):
 *   1. Make/CMake registration of src/cognitive/embedding_retrieval_gate.cpp
 *      and the cutwire test.
 *   2. A production call path (CLI/MCP/workspace search) gated by the off-by-
 *      default config with canary + cut-wire wiring observation.
 *   3. Live A/B and independent judge receipts before any default-on change.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::retrieval_gate {

inline constexpr uint32_t kMaxEmbeddingDim = 4096;
inline constexpr uint32_t kMaxCandidates   = 100000;
inline constexpr uint32_t kMaxFeatures     = 16;
inline constexpr uint32_t kMaxFusionK      = 10000;
inline constexpr double   kMaxHybridWeight = 64.0;

struct GateLimits {
    uint32_t max_dim        = kMaxEmbeddingDim;
    uint32_t max_candidates = kMaxCandidates;
    uint32_t max_features   = kMaxFeatures;
};

std::string sha256_hex(std::string_view data);

/* --------------------------------------------------------------------------
 * Rerank (logistic regression over dense+lexical features)
 * ------------------------------------------------------------------------ */
struct RerankModel {
    uint32_t n_features = 0;
    std::vector<double> mean;
    std::vector<double> stddev;
    std::vector<double> weights;
    double bias = 0.0;
    std::string sha256; /* sealed canonical model hash; required when enabled */
};

void   seal_rerank_model(RerankModel& model);
bool   verify_rerank_model(const RerankModel& model, std::string* reason = nullptr);
double rerank_eval_unsealed(const RerankModel& model, const double* features) noexcept;

/* --------------------------------------------------------------------------
 * Hybrid RRF
 * ------------------------------------------------------------------------ */
struct HybridRrfConfig {
    double weight = 1.0;
    double rrf_k  = 60.0;
    std::string sha256;
};
void seal_hybrid_rrf_config(HybridRrfConfig& cfg);
bool verify_hybrid_rrf_config(const HybridRrfConfig& cfg, std::string* reason = nullptr);

/* --------------------------------------------------------------------------
 * Binary embedding compression index (centered sign bits, packed)
 * ------------------------------------------------------------------------ */
struct BinaryIndex {
    bool ok = false;
    std::string reason;
    uint32_t dim = 0;
    uint32_t rows = 0;
    uint32_t header_bytes = 0;
    uint64_t mean_bytes = 0;
    uint64_t payload_bytes = 0;
    std::vector<double> mean;      /* dim */
    std::vector<uint8_t> packed;   /* rows * ceil(dim/8) */
    std::string sha256;            /* seal over canonical serialized index */
};

struct BinaryIndexBuildConfig {
    uint32_t max_dim  = kMaxEmbeddingDim;
    uint32_t max_rows = kMaxCandidates;
};

/* Build a sealed centered sign-bit index from row-major float embeddings. */
BinaryIndex build_binary_index(const float* rows, uint32_t n_rows, uint32_t dim,
                               const BinaryIndexBuildConfig& cfg = {});

/* Recompute canonical serialization and verify sha256/sizes. */
bool verify_binary_index(const BinaryIndex& index, std::string* reason = nullptr);
std::vector<uint8_t> serialize_binary_index(const BinaryIndex& index);

/* Encode a query vector using the index's train mean (query sign bits). */
bool binary_encode_query(const BinaryIndex& index, const float* query, uint32_t dim,
                         std::vector<uint8_t>& packed, std::string* reason = nullptr);

/* Score all indexed rows by normalized Hamming similarity
 * (dim - 2*hamming)/dim. Returns n_rows scores in [−1,1]. */
bool binary_search(const BinaryIndex& index, const std::vector<uint8_t>& query_packed,
                   std::vector<double>& scores, std::string* reason = nullptr);

/* Convenience: encode query and score in one verified call. */
bool binary_search_query(const BinaryIndex& index, const float* query, uint32_t dim,
                         std::vector<double>& scores, std::string* reason = nullptr);

/* --------------------------------------------------------------------------
 * Prefix bridge (affine source->target map)
 * ------------------------------------------------------------------------ */
struct PrefixBridgeModel {
    uint32_t in_dim  = 0;
    uint32_t out_dim = 0;
    std::vector<double> mean_in; /* in_dim */
    std::vector<double> matrix;  /* out_dim x in_dim row-major */
    std::vector<double> bias;    /* out_dim, optional (empty => zeros) */
    std::string sha256;
};
void seal_prefix_bridge_model(PrefixBridgeModel& model);
bool verify_prefix_bridge_model(const PrefixBridgeModel& model, std::string* reason = nullptr);
bool apply_prefix_bridge_model(const PrefixBridgeModel& model, const float* input,
                               std::vector<float>& out, std::string* reason = nullptr);

/* --------------------------------------------------------------------------
 * Opt-in gate facade (default disabled -> identity for every operation)
 * ------------------------------------------------------------------------ */
struct RetrievalGateConfig {
    bool enabled = false; /* master switch: default OFF */
    bool rerank_enabled = false;
    bool hybrid_enabled = false;
    bool compression_enabled = false;
    bool prefix_bridge_enabled = false;
    GateLimits limits{};
    RerankModel rerank;
    HybridRrfConfig hybrid;
    BinaryIndexBuildConfig compression;
    PrefixBridgeModel prefix_bridge;
};

struct ScoreResult {
    bool ok = false;
    bool identity = false;
    std::string reason;
    std::vector<double> scores;
};

struct CompressedBatch {
    bool ok = false;
    bool identity = false;
    std::string reason;
    uint32_t rows = 0;
    uint32_t dim = 0;
    uint32_t dim_padded = 0;
    uint64_t input_bytes = 0;
    uint64_t header_bytes = 0;
    uint64_t mean_bytes = 0;
    uint64_t payload_bytes = 0;
    uint64_t total_bytes = 0;
    std::vector<float> f32;         /* identity copy when disabled */
    std::vector<double> mean;
    std::vector<uint8_t> packed;
    std::string index_sha256;
};

struct BridgeBatchResult {
    bool ok = false;
    bool identity = false;
    std::string reason;
    uint32_t rows = 0;
    uint32_t in_dim = 0;
    uint32_t out_dim = 0;
    std::vector<float> values; /* row-major rows x out_dim */
};

class RetrievalGate {
public:
    RetrievalGate() = default;
    explicit RetrievalGate(RetrievalGateConfig cfg) : cfg_(std::move(cfg)) {}
    const RetrievalGateConfig& config() const noexcept { return cfg_; }
    bool enabled() const noexcept { return cfg_.enabled; }

    /* Identity (copies raw_scores) when master or rerank disabled. */
    ScoreResult rerank(const std::vector<double>& raw_scores, const double* features_flat,
                       uint32_t n_candidates, uint32_t n_features) const;

    /* Identity (copies dense_scores) when master or hybrid disabled. */
    ScoreResult hybrid_rrf(const std::vector<double>& dense_scores,
                           const std::vector<double>& lexical_scores) const;

    /* Identity (copies float rows, exact bytes) when master or compression disabled. */
    CompressedBatch compress(const float* rows, uint32_t n_rows, uint32_t dim) const;

    /* Identity (copies input rows) when master or prefix bridge disabled. */
    BridgeBatchResult prefix_bridge(const float* rows, uint32_t n_rows, uint32_t in_dim) const;

private:
    RetrievalGateConfig cfg_;
};

/* --------------------------------------------------------------------------
 * Canary / cutwire self-check
 * ------------------------------------------------------------------------ */
struct GateSelfCheck {
    bool ok = false;
    int checks_passed = 0;
    int checks_failed = 0;
    std::vector<std::string> details;
};
GateSelfCheck run_gate_canary();

} // namespace cyber::retrieval_gate
