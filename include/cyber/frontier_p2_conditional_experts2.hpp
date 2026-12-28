#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_conditional_experts2.hpp - P2-W3 Phase-2 R&D extension of
// conditional experts / routing / distillation primitives.
//
// Adds to (read-only) P2-W2 primitives:
//   * multi-prototype diagonal-covariance (Mahalanobis) router;
//   * class-conditional diagonal Gaussian generative classifiers (LDA/QDA)
//     usable as OOD fallback or standalone baselines;
//   * exact bit-packed per-row symmetric/asymmetric quantizers (int8 / nibble
//     int4 / 2-bit) with honest header/scale/min/bias byte accounting;
//   * 1D k-means weight codebooks (per-expert or shared) with bit-packed
//     indices and exact byte accounting;
//   * real sparse storage codec (row bitmask + packed nonzero values + scales)
//     for magnitude-pruned MLPs, with exact byte accounting;
//   * weighted multi-teacher temperature-softmax targets.
//
// Clean-room, classical CPU, deterministic (SplitMix64 only), C++17 standard
// library. R&D testbench only: not a live-LLM claim, not wired into a
// production loader. No filesystem/network/time/thread/GPU/secret access.
// -----------------------------------------------------------------------------

#include "cyber/frontier_p2_conditional_experts.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2w3 {

namespace p2w1 = ::cyber::frontier::p2w1;
namespace p2w2 = ::cyber::frontier::p2w2;

// ---------------------------------------------------------------------------
// Multi-prototype diagonal-covariance Mahalanobis router
// ---------------------------------------------------------------------------
struct MultiProtoRouter {
    int dim = 0;
    int classes = 0;
    int prototypes_per_class = 1;
    double var_floor = 1e-4;
    // mean[(c * prototypes_per_class + p) * dim + d]
    std::vector<double> mean;
    std::vector<double> var; // dim, shared diagonal variance across all points
};

// Deterministic k-means per class (deterministic seed selects initial exemplars,
// Lloyd iterations with stable tie-breaking). Shared diagonal variance is
// estimated from final assignments.
MultiProtoRouter fit_multiprototype_router(
    const std::vector<std::vector<double>> & X, const std::vector<int> & y,
    int classes, int prototypes_per_class, std::uint64_t seed,
    int iterations = 12);
std::vector<double> multiproto_scores(const MultiProtoRouter & r,
                                      const std::vector<double> & x);
double multiproto_min_distance(const MultiProtoRouter & r,
                               const std::vector<double> & x,
                               int * route_out = nullptr);
std::uint64_t multiproto_param_count(const MultiProtoRouter & r) noexcept;

// ---------------------------------------------------------------------------
// Class-conditional diagonal Gaussian generative classifier (LDA / QDA)
// ---------------------------------------------------------------------------
struct GenerativeModel {
    int dim = 0;
    int classes = 0;
    bool per_class_var = true;
    double var_floor = 1e-3;
    std::vector<double> mean;      // classes x dim
    std::vector<double> var;       // per_class ? classes x dim : dim
    std::vector<double> log_prior; // classes
};

GenerativeModel fit_generative_model(const std::vector<std::vector<double>> & X,
                                     const std::vector<int> & y, int classes,
                                     bool per_class_var,
                                     double var_floor = 1e-3);
std::vector<double> generative_logits(const GenerativeModel & g,
                                      const std::vector<double> & x);
std::uint64_t generative_param_count(const GenerativeModel & g) noexcept;

// ---------------------------------------------------------------------------
// Bit-packed per-row quantizer (exact byte accounting)
// ---------------------------------------------------------------------------
enum class QuantMode : std::uint8_t {
    SymmetricPerRow = 0,  // signed levels -(2^(b-1)-1)..+(2^(b-1)-1)
    AsymmetricPerRow = 1, // min + q*(max-min)/(2^b-1), levels 0..2^b-1
};

struct CodecStats {
    int bits = 0;
    bool asymmetric = false;
    bool sparse = false;
    bool codebook = false;
    std::uint64_t weight_count = 0;
    std::uint64_t rows = 0;
    std::uint64_t nnz = 0;
    std::uint64_t header_bytes = 0;
    std::uint64_t packed_weight_bytes = 0;
    std::uint64_t scale_bytes = 0;
    std::uint64_t min_bytes = 0;
    std::uint64_t bias_bytes = 0;
    std::uint64_t codebook_bytes = 0;
    std::uint64_t mask_bytes = 0;
    std::uint64_t total_bytes = 0;
    double nonzero_fraction = 1.0;
};

// Exact stored-bytes convention: 32-byte model header + 16-byte per-layer
// header, packed weight payload (per row, LSB-first code packing, row padded to
// whole bytes), fp32 scales (4 B/row), fp32 row mins for asymmetric (4 B/row),
// fp32 biases (4 B/bias).
struct PackedMlp {
    int bits = 8;
    QuantMode mode = QuantMode::SymmetricPerRow;
    std::vector<int> sizes;
    p2w1::Act act = p2w1::Act::Tanh;
    std::vector<int> bytes_per_row;             // per layer
    std::vector<std::vector<std::uint8_t>> data; // per layer packed codes
    std::vector<std::vector<float>> scales;      // per layer rows
    std::vector<std::vector<float>> mins;        // per layer rows (asym only)
    std::vector<std::vector<float>> biases;      // per layer
    CodecStats stats;
};

PackedMlp pack_mlp_bitpack(const p2w1::Mlp & m, int bits, QuantMode mode);
p2w1::Mlp unpack_mlp_bitpack(const PackedMlp & p);

// Bit-packed per-row LoRA adapter codec (A and B factors of every layer).
// Header: 32-byte model header + 32-byte per-layer header (A+B descriptors).
struct PackedLora {
    int bits = 8;
    QuantMode mode = QuantMode::SymmetricPerRow;
    int model_rank = 0;
    std::vector<int> layer_in;
    std::vector<int> layer_out;
    std::vector<int> layer_rank;
    std::vector<int> a_bytes_per_row;
    std::vector<int> b_bytes_per_row;
    std::vector<std::vector<std::uint8_t>> a_data;
    std::vector<std::vector<std::uint8_t>> b_data;
    std::vector<std::vector<float>> a_scales;
    std::vector<std::vector<float>> b_scales;
    std::vector<std::vector<float>> a_mins;
    std::vector<std::vector<float>> b_mins;
    CodecStats stats;
};

PackedLora pack_lora_bitpack(const p2w1::Lora & lora, int bits, QuantMode mode);
p2w1::Lora unpack_lora_bitpack(const PackedLora & p);

// ---------------------------------------------------------------------------
// 1D k-means codebooks (per-expert or shared) with bit-packed indices
// ---------------------------------------------------------------------------
struct WeightCodebook {
    int bits = 4;
    int entries = 16;
    std::vector<float> centroids; // fp32, sorted after fitting
};

// Deterministic 1D Lloyd k-means on raw weight values. Initial centroids at
// evenly spaced empirical quantiles. Empty clusters are re-seeded at the
// farthest point. Returns centroids sorted ascending.
WeightCodebook fit_weight_codebook(const std::vector<double> & values, int bits,
                                   int iterations = 12);
// 16-byte codebook header + entries*4 fp32 centroid bytes.
std::uint64_t codebook_storage_bytes(const WeightCodebook & cb) noexcept;

struct PackedCodebookMlp {
    int bits = 4;
    std::vector<int> sizes;
    p2w1::Act act = p2w1::Act::Tanh;
    WeightCodebook codebook;
    bool owns_codebook = true;
    std::vector<int> bytes_per_row;             // per layer
    std::vector<std::vector<std::uint8_t>> data; // packed code indices
    std::vector<std::vector<float>> biases;      // fp32
    CodecStats stats;
};

PackedCodebookMlp pack_mlp_codebook(const p2w1::Mlp & m, int bits);
PackedCodebookMlp pack_mlp_codebook_with_codebook(const p2w1::Mlp & m,
                                                  const WeightCodebook & cb,
                                                  bool include_codebook);
p2w1::Mlp unpack_mlp_codebook(const PackedCodebookMlp & p);

// ---------------------------------------------------------------------------
// Sparse storage codec (row bitmask + packed signed values + per-row scale)
// ---------------------------------------------------------------------------
// Prunes the smallest `prune_fraction` of weight entries by global magnitude
// (deterministic tie-break layer/row/col), then stores kept entries in a row
// bitmask + packed symmetric-value codec with per-row fp32 scale. Values use
// `bits` signed bits (2..8); zero-valued kept entries still occupy code slots.
struct PackedSparseMlp {
    int bits = 8;
    std::vector<int> sizes;
    p2w1::Act act = p2w1::Act::Tanh;
    std::vector<int> mask_bytes_per_row;                  // per layer
    std::vector<std::vector<std::uint8_t>> masks;         // layer rows*maskbytes
    std::vector<std::vector<int>> val_bytes_per_row;      // layer x row
    std::vector<std::vector<std::uint8_t>> data;          // layer packed values
    std::vector<std::vector<float>> scales;               // layer x row
    std::vector<std::vector<float>> biases;               // layer
    double prune_fraction = 0.0;
    std::uint64_t nnz = 0;
    CodecStats stats;
};

PackedSparseMlp pack_mlp_sparse(const p2w1::Mlp & m, double prune_fraction,
                                int bits = 8);
p2w1::Mlp unpack_mlp_sparse(const PackedSparseMlp & p);

// ---------------------------------------------------------------------------
// Weighted multi-teacher targets
// ---------------------------------------------------------------------------
std::vector<std::vector<double>> multi_teacher_target_probs_T_weighted(
    const std::vector<p2w1::Mlp> & teachers,
    const std::vector<double> & weights,
    const std::vector<std::vector<double>> & features, double T);

} // namespace p2w3
} // namespace frontier
} // namespace cyber
