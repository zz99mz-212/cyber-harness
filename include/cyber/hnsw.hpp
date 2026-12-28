#pragma once

// HNSW (Hierarchical Navigable Small World) approximate nearest-neighbour
// index, clean-room implementation for the cyber-harness cognitive plane.
//
// Design notes:
//  - Multi-layer proximity graph. Every node gets a top level drawn from a
//    seeded SplitMix64 stream, so construction is reproducible for a fixed
//    seed and insertion order.
//  - Bidirectional links; neighbour lists are pruned with the diversified
//    HNSW heuristic (a candidate is kept only when it is closer to the owning
//    node than to any already-kept neighbour), Mmax0 at layer 0 and M above.
//  - Removals are real excisions: the victim is unlinked from every surviving
//    adjacency list and its orphaned neighbours are reconnected to each other
//    (nearest first, bounded by the degree cap), then the entry point is
//    re-elected. The repair is deterministic (node index order, id tie-break).
//  - Distances are squared L2 (default) or cosine distance (1 - cos).
//  - Optional symmetric int8 quantization (HnswConfig::quantization): vectors
//    are stored as int8 codes in [-127, 127] plus one float scale per vector
//    (and the cached squared code norm). The int8 dot kernel uses
//    _mm256_maddubs_epi16/_mm256_madd_epi16 with an exact scalar oracle that
//    accumulates in int32: the two paths are bit-identical because integer
//    addition is associative and the [-127,127] code range cannot saturate the
//    int16 intermediate. FP32 is the default and is unchanged.
//  - AVX2 kernels have scalar oracles. The float scalar oracle accumulates in
//    the same eight-lane order as the AVX2 reduction so the two paths agree to
//    a documented 1e-6 relative tolerance (bit parity on the common paths).

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::ann {

// Storage precision for the vector payload. None (FP32) is the default and the
// only mode the original code path uses; Int8 is opt-in.
enum class Quantization : uint8_t { None = 0, Int8 = 1 };

struct HnswConfig {
    size_t   M               = 16;
    size_t   Mmax0           = 32;
    size_t   ef_construction = 200;
    // Default query beam. On the reference experiment (N=10k, 64-d Gaussian,
    // 200 queries, k=10, M=16, Mmax0=32, ef_construction=200) recall@10 is
    // 0.9245 at ef=64 and does not reach the 0.95 target there; a finer sweep
    // measures the crossing at ef=82 (0.9510), with 88 -> 0.9560,
    // 96 -> 0.9650 and 128 -> 0.9800. 82 is the smallest measured ef that
    // reaches 0.95, so it is the documented default.
    size_t   ef_search       = 82;
    uint64_t seed            = 0xC0FFEE;
    // Optional symmetric int8 storage. Default None keeps the FP32 path.
    Quantization quantization = Quantization::None;
};

enum class Metric : uint8_t { L2 = 0, Cosine = 1 };

// Caller-owned scratch for the allocation-free query overload below. Every
// buffer keeps its capacity between calls: size it once with
// HnswIndex::prepare(scratch), then reuse it for any number of queries. It is
// valid only for the index that prepared it (re-prepare after an insert).
struct HnswSearchScratch {
    std::vector<uint8_t>                    visited;    // per-node visited bitmap
    std::vector<std::pair<float, uint32_t>> candidates; // min-heap (distance, node)
    std::vector<std::pair<float, uint32_t>> results;    // max-heap (distance, node)
    std::vector<std::pair<uint32_t, float>> out;        // sorted (id, distance) hits
    std::vector<int8_t>                    q8;         // quantized query (Int8 mode)
};

class HnswIndex {
public:
    explicit HnswIndex(HnswConfig config = {}, Metric metric = Metric::L2);

    // Inserts or updates `id`. Re-inserting a removed id makes it present again
    // (a real removal unlinks the node, so the id maps to a fresh node).
    // Throws std::invalid_argument on a null/empty vector or dimension mismatch.
    void insert(uint32_t id, const float* vec, size_t dim);

    // Returns up to k (id, distance) pairs sorted by ascending distance.
    // `ef` <= 0 selects HnswConfig::ef_search; it is clamped to at least k.
    //
    // This overload ALLOCATES on every call: the visited bitmap, the two heap
    // buffers and the returned vector are all heap-backed. Hot paths should use
    // the scratch overload below instead.
    std::vector<std::pair<uint32_t, float>> search(const float* q, size_t dim, size_t k,
                                                   size_t ef = 0) const;

    // Sizes `scratch` for this index (visited bitmap = node count, heaps and
    // result buffer reserved to the same bound). This is the only call that may
    // allocate; after it, and as long as the index is not mutated, the scratch
    // overload below performs zero heap allocations.
    void prepare(HnswSearchScratch& scratch) const;

    // Allocation-free query path: same results as search(), written into
    // scratch.out and returned as a span that aliases it (invalidated by the
    // next call with the same scratch). Zero heap allocations in steady state
    // (after prepare() and no intervening insert/load/clear). If the index grew
    // since prepare(), the buffers are resized on demand - that reallocation is
    // the caller's signal to re-prepare.
    std::span<const std::pair<uint32_t, float>> search(const float* q, size_t dim, size_t k,
                                                      size_t ef,
                                                      HnswSearchScratch& scratch) const;

    bool   remove(uint32_t id);
    size_t size() const noexcept;         // live (non-tombstoned) entries
    size_t memory_bytes() const noexcept; // owned heap estimate, in bytes

    bool save(const std::string& path) const;
    bool load(const std::string& path);

    size_t            dim() const noexcept { return dim_; }
    int               max_level() const noexcept { return max_level_; }
    bool              contains(uint32_t id) const noexcept;
    const HnswConfig& config() const noexcept { return config_; }
    Metric            metric() const noexcept { return metric_; }
    void              clear();

    // Distance kernels exposed for parity tests.
    static float l2_sq_scalar(const float* a, const float* b, size_t dim) noexcept;
    static float l2_sq_avx2(const float* a, const float* b, size_t dim) noexcept;
    static float cosine_scalar(const float* a, const float* b, size_t dim) noexcept;
    static float cosine_avx2(const float* a, const float* b, size_t dim) noexcept;
    // Int8 dot product (the quantized distance kernel). Both inputs must be
    // codes in [-127, 127]; then the AVX2 path is bit-identical to the scalar
    // oracle (exact int32 accumulation, no int16 saturation).
    static int32_t dot_i8_scalar(const int8_t* a, const int8_t* b, size_t dim) noexcept;
    static int32_t dot_i8_avx2(const int8_t* a, const int8_t* b, size_t dim) noexcept;

private:
    struct Node {
        uint32_t                          id    = 0;
        uint32_t                          level = 0; // top layer
        bool                              alive = true;
        std::vector<std::vector<uint32_t>> links;   // links[l] valid for l <= level
    };

    // A query prepared once per search/insert: the float vector (FP32 mode) or
    // its int8 code + scale + squared norm (Int8 mode).
    struct QueryRef {
        const float*  f     = nullptr;
        const int8_t* q8    = nullptr;
        float         scale = 0.0f;
        uint64_t      norm  = 0;
    };

    const float* node_vec(uint32_t node) const noexcept {
        return data_.data() + static_cast<size_t>(node) * dim_;
    }
    const int8_t* node_qvec(uint32_t node) const noexcept {
        return qdata_.data() + static_cast<size_t>(node) * dim_;
    }

    float    distance(const float* a, const float* b, size_t dim) const noexcept;
    float    distance_nodes(uint32_t a, uint32_t b) const noexcept;
    float    distance_query(const QueryRef& q, uint32_t node) const noexcept;
    // Symmetric int8 quantizer: a max-abs initial scale refined by two
    // least-squares fixed-point steps, codes rounded and clamped to [-127, 127],
    // norm = sum of squared codes (cached so distances need only the dot).
    void     quantize_vec(const float* v, int8_t* out, float& scale,
                          uint64_t& norm) const noexcept;
    uint32_t random_level();
    void     prune(uint32_t node, uint32_t level, size_t max_links);
    // Diversified neighbour selection: keeps a candidate only when it is closer
    // to `base` than to every already-selected neighbour, then (with
    // keep_pruned) backfills to `max_links` with the nearest leftovers.
    std::vector<uint32_t> select_neighbors(std::vector<std::pair<float, uint32_t>> scored,
                                          size_t max_links) const;
    std::vector<std::pair<float, uint32_t>> search_layer(const QueryRef& q, uint32_t entry,
                                                        size_t ef, uint32_t level) const;
    // Allocation-free search_layer: reuses scratch.visited/candidates/results.
    // Requires scratch to hold at least nodes_.size() entries per buffer.
    void search_layer_scratch(const QueryRef& q, uint32_t entry, size_t ef, uint32_t level,
                              HnswSearchScratch& scratch) const;

    HnswConfig                             config_;
    Metric                                 metric_ = Metric::L2;
    Quantization                           quant_  = Quantization::None;
    size_t                                 dim_    = 0;
    std::vector<Node>                      nodes_;
    std::vector<float>                     data_;   // FP32 payload: nodes_.size() * dim_
    std::vector<int8_t>                    qdata_;  // Int8 codes: nodes_.size() * dim_
    std::vector<float>                     scales_; // Int8 per-vector scale
    std::vector<uint64_t>                  qnorms_; // Int8 per-vector squared code norm
    std::unordered_map<uint32_t, uint32_t>  id_to_node_;
    uint32_t                               entry_ = 0xFFFFFFFFu;
    int                                    max_level_ = -1;
    size_t                                 alive_count_ = 0;
    uint64_t                               rng_state_ = 0;
};

} // namespace cyber::ann
