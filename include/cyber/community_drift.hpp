#pragma once

// USCWM Plan 31 Wave 9 lane P31-L9.3 (Plan 31 §4.3 P5/P6/P7/P9, Appendix J.3,
// REQ-31-21/22). Four folded planes in one header so the private build can link
// them as a single translation unit set:
//
//   P5  sparse Louvain local-move modularity pass, real temporal community
//       drift against the previous generation's community ids, and a
//       misplaced-file detector.
//   P6  closed-form 64B cache-line false-sharing detector over struct field
//       layouts (FS-1..FS-4) plus the symbolic loop stride conflict classifier
//       (ST-1) and the working-set overflow check (WS-1/WS-2).
//   P7  Fusion Hub weighted-evidence accumulator with O(1) finding dedup and
//       CONTRADICT conflict-as-edge preservation (a conflict is never silently
//       dropped).
//   P9  int8 symmetric-quantized OnlineHnsw with true neighbour-link repair on
//       delete, deterministic XorShift level assignment, and an AVX2
//       _mm256_maddubs_epi16 / _mm256_madd_epi16 dot product with a scalar
//       parity oracle.
//
// Honesty contract: every "count" below is computed from real input, never
// defaulted. An empty or malformed input is an explicit typed absence
// (documented in the function comment), never a fabricated zero that reads as
// success.

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::uscwm {

// ===========================================================================
// P5 - Sparse Louvain, temporal drift and misplaced files
// ===========================================================================

// Compressed sparse row graph with float edge weights. The representation is
// directed; Louvain treats it as undirected and expects both directions to be
// present (see from_undirected_edges). Self loops are rejected by
// from_undirected_edges because modularity's 2m normalisation assumes A_ii = 0.
struct WeightedCsr {
    uint32_t              n{0};
    std::vector<uint32_t> row_ptr;
    std::vector<uint32_t> col_idx;
    std::vector<float>    weights;

    bool valid() const noexcept;

    // Symmetric CSR from undirected edges. Parallel edges accumulate. A self
    // loop (u == v) is skipped: it has no Louvain modularity meaning here.
    static WeightedCsr from_undirected_edges(
        uint32_t n, const std::vector<std::pair<uint32_t, uint32_t>>& edges,
        float weight = 1.0f);
};

// Result of one Louvain generation. `community_id[u]` is the community of node
// u in this generation; `migrated_nodes` is the exact number of nodes whose id
// differs from the previous generation (only counted when the caller supplied a
// previous vector of length n - otherwise it stays 0 and that is a typed
// absence, not "no drift").
struct DriftReport {
    std::vector<uint32_t> community_id;
    uint32_t              migrated_nodes{0};
    double                modularity_q{0.0};
    // File ids whose nodes did not agree on one community; filled only by
    // detect_misplaced_files, left empty here.
    std::vector<uint32_t> misplaced_files;
};

// Sparse Louvain local-move pass. Deterministic: nodes are visited in index
// order and ties on modularity gain prefer the smaller community id. `gamma`
// is the resolution parameter (1.0 = classic modularity).
//
// NODATA: n == 0 or a malformed CSR returns an all-default report whose
// community_id is empty (callers must check size() == n). A graph with no
// positive edge weight returns the singleton partition with modularity 0.
DriftReport run_louvain_and_drift(uint32_t n,
                                  const std::vector<uint32_t>& row_ptr,
                                  const std::vector<uint32_t>& col_idx,
                                  const std::vector<float>& weights,
                                  const std::vector<uint32_t>& prev_community_id,
                                  double gamma = 1.0);

// Newman modularity of a partition, Q = sum_c [ in_c/m - (tot_c/2m)^2 ].
// Returns 0 for an empty graph or when community_id.size() != n.
double modularity_q(uint32_t n, const std::vector<uint32_t>& row_ptr,
                    const std::vector<uint32_t>& col_idx,
                    const std::vector<float>& weights,
                    const std::vector<uint32_t>& community_id,
                    double gamma = 1.0);

// Misplaced-file detector: a file is misplaced when its nodes are split across
// communities, i.e. when the largest community share of the file is at or below
// `split_fraction`. Files entirely inside one community are never flagged.
// `file_of_node` must be length community_id.size(); ids >= file_count are
// ignored. Returned ids are ascending and unique.
std::vector<uint32_t> detect_misplaced_files(
    const std::vector<uint32_t>& community_id,
    const std::vector<uint32_t>& file_of_node, uint32_t file_count,
    double split_fraction = 0.5);

// ===========================================================================
// P6 - Closed-form cache locality (FS-1..4, ST-1, WS-1/2)
// ===========================================================================

// Update domains of a struct field. ReadMostly is never written by the hot
// path; WriteHot is written every iteration; Atomic is written by atomic RMW.
enum class FieldDomain : uint8_t { ReadMostly = 0, WriteHot = 1, Atomic = 2 };

struct StructFieldLayout {
    std::string name;
    uint32_t    byte_offset{0};
    uint32_t    byte_size{0};
    FieldDomain domain{FieldDomain::ReadMostly};
};

// One false-sharing pair: fields field_a/field_b touch the same 64B line and
// have different update domains with at least one mutable side.
struct FalseSharingPair {
    uint32_t    line{0};
    uint32_t    field_a{0};
    uint32_t    field_b{0};
    FieldDomain domain_a{FieldDomain::ReadMostly};
    FieldDomain domain_b{FieldDomain::ReadMostly};
};

struct FalseSharingReport {
    uint32_t conflict_lines{0};     // lines holding >= 2 domains incl. a mutable one
    uint32_t conflict_pairs{0};     // domain-differing mutable/other field pairs
    uint32_t straddling_fields{0};  // fields crossing a line boundary
    std::vector<FalseSharingPair> conflicts; // deterministic (line, a, b) order
};

// FS-1..FS-4: bucket fields into `line_bytes` (default 64) update-domain
// masks. A line is a conflict when it contains WriteHot or Atomic together with
// any other domain. Zero-size fields are treated as one byte at their offset.
FalseSharingReport analyze_false_sharing(
    const std::vector<StructFieldLayout>& fields, uint32_t line_bytes = 64);

// One array reference in a symbolic loop nest.
struct LoopAccess {
    std::string name;
    uint64_t    base_offset{0};   // byte offset of the first element
    int64_t     stride_bytes{0};  // signed byte distance between iterations
    uint32_t    element_bytes{1};
    uint64_t    elements{0};      // trip count touched by this reference
    FieldDomain domain{FieldDomain::ReadMostly};
};

enum class StrideClass : uint8_t {
    Unit = 0,     // stride == element size (or no access): contiguous
    Constant,     // fixed non-conflicting stride
    Conflict,     // power-of-two stride aliasing one cache set (ST-1)
    Irregular     // mixed signs / zero stride: cannot be classified
};

struct LoopStrideReport {
    StrideClass stride_class{StrideClass::Unit};
    bool        stride_conflict{false};
    bool        working_set_overflow{false};
    uint64_t    working_set_bytes{0};
    uint32_t    sets{0};            // capacity_bytes / (line_bytes * assoc)
    uint32_t    stride_gcd_lines{0};
    std::vector<std::pair<size_t, size_t>> conflicting_pairs; // (i, j), i < j
};

// ST-1: two references conflict when gcd(their line strides) is a nonzero
// multiple of the cache set count, so both walk the same set forever. A single
// reference self-conflicts when its line stride is a multiple of the set count.
// WS-1/WS-2: working set is the summed byte span of every reference,
// (elements - 1) * |stride| + element_bytes, saturating; overflow is
// working_set_bytes > capacity_bytes.
LoopStrideReport classify_loop_strides(
    const std::vector<LoopAccess>& accesses, uint32_t line_bytes = 64,
    uint64_t capacity_bytes = 32 * 1024, uint32_t associativity = 8);

// ===========================================================================
// P7 - Fusion Hub (weighted evidence, O(1) dedup, CONTRADICT as edge)
// ===========================================================================

struct FusionSignal {
    std::string entity_id;
    std::string feeder_id;
    double      feeder_precision{0.85}; // in [0, 1], clamped on ingest
    int8_t      polarity{+1};           // > 0 supports, < 0 refutes
};

enum class FusionEdgeKind : uint8_t { Supports = 0, Refutes = 1, Contradicts = 2 };

struct FusionEdge {
    std::string    entity_id;
    FusionEdgeKind kind{FusionEdgeKind::Supports};
    std::string    from_feeder;
    std::string    to_feeder; // empty for Supports/Refutes
    double         weight{0.0};
};

struct FusedEntityVerdict {
    double   weighted_score{0.0}; // (sum pos - sum neg) / (sum pos + sum neg)
    bool     has_contradiction{false};
    uint32_t supporting{0};
    uint32_t refuting{0};
};

// Q16 evidence accumulation: precisions are Q16 (0..65535) and polarity is
// +1/-1. q16_score is (pos - neg) * 65535 / (pos + neg), 0 when no evidence.
struct FusionQ16 {
    int32_t pos_weight{0};
    int32_t neg_weight{0};
    int32_t q16_score{0};
    bool    contradiction{false};
};

// AVX2 path (_mm256_madd_epi16 over the sign-masked Q16 weights) with a scalar
// parity oracle. accumulate_evidence_q16 dispatches on runtime AVX2 support;
// accumulate_evidence_q16_scalar is always the reference.
FusionQ16 accumulate_evidence_q16(const int16_t* precision_q16,
                                  const int8_t* polarity, size_t n) noexcept;
FusionQ16 accumulate_evidence_q16_scalar(const int16_t* precision_q16,
                                        const int8_t* polarity,
                                        size_t n) noexcept;

// Single accumulator keyed by (entity_id, feeder_id). Adding the same pair
// twice updates the existing record instead of growing the store (O(1) average
// via a hash key). Every entity that has both a supporting and a refuting
// feeder yields explicit CONTRADICT edges, so a conflict is preserved as an
// edge rather than being averaged away.
class FusionHub {
public:
    explicit FusionHub(size_t feeder_capacity = 0);

    void add_signal(const FusionSignal& signal);

    FusedEntityVerdict verdict(const std::string& entity_id) const;

    // All Support/Refute edges plus one CONTRADICT edge per
    // (supporting, refuting) feeder pair. Sorted for determinism.
    std::vector<FusionEdge> edges() const;

    size_t signal_count() const noexcept { return records_.size(); }
    size_t entity_count() const noexcept { return entities_.size(); }
    size_t dedup_hits() const noexcept { return dedup_hits_; }
    // Entities with at least one supporting and one refuting signal.
    size_t contradiction_count() const;

private:
    struct Record {
        std::string entity_id;
        std::string feeder_id;
        double      precision{0.0};
        int8_t      polarity{0};
        uint32_t    entity_slot{0};
    };
    struct EntitySlot {
        std::string           entity_id;
        std::vector<uint32_t> record_ids;
    };

    static std::string make_key(const std::string& entity,
                               const std::string& feeder);

    size_t                                 feeder_capacity_{0};
    std::vector<Record>                    records_;
    std::vector<EntitySlot>                entities_;
    std::unordered_map<std::string, uint32_t> key_to_record_;
    std::unordered_map<std::string, uint32_t> entity_to_slot_;
    size_t                                 dedup_hits_{0};
};

// ===========================================================================
// P9 - int8 OnlineHnsw with true neighbour-link repair on delete
// ===========================================================================

// Repair physically excises the victim, reconnects its surviving neighbours
// and re-elects the entry point. Tombstone is the non-vacuity oracle only: the
// victim is dead for both results and expansion, its links are retained, and
// the graph slowly clogs with unusable hops (the failure mode repair fixes).
enum class Q8DeletePolicy : uint8_t { Repair = 0, Tombstone = 1 };

struct Q8HnswConfig {
    uint32_t       dim{0};
    size_t         M{8};
    size_t         Mmax0{16};
    size_t         ef_construction{64};
    size_t         ef_search{32};
    uint64_t       seed{0x9E3779B97F4A7C15ULL};
    Q8DeletePolicy delete_policy{Q8DeletePolicy::Repair};
};

// Symmetric int8 HNSW. Scores are raw int8 dot products (larger = closer), so
// callers normalise vectors before upsert if they want cosine ranking. The
// graph is flat storage: data_ is nodes * dim int8. Levels come from a
// deterministic XorShift64 stream seeded by Q8HnswConfig::seed, so the same
// (seed, insertion order) builds the same graph.
class OnlineHnswQ8 {
public:
    explicit OnlineHnswQ8(Q8HnswConfig config = {});

    // Inserts or updates `id`. Returns false on a null vector or dim == 0.
    bool upsert(uint32_t id, const int8_t* vec);

    // Physically removes `id` (Repair) or tombstones it (Tombstone oracle).
    bool remove(uint32_t id);

    // Up to k (id, dot) pairs sorted by descending dot. ef == 0 selects
    // Q8HnswConfig::ef_search and is clamped to at least k.
    std::vector<std::pair<uint32_t, int32_t>> search(const int8_t* query,
                                                    size_t k,
                                                    size_t ef = 0) const;

    bool   contains(uint32_t id) const noexcept;
    size_t size() const noexcept { return alive_count_; }
    size_t capacity() const noexcept { return nodes_.size(); }
    uint32_t dim() const noexcept { return dim_; }
    int    max_level() const noexcept { return max_level_; }
    const Q8HnswConfig& config() const noexcept { return config_; }
    uint64_t rng_state() const noexcept { return rng_state_; }

    // Adjacency of `id` at `level` as external ids, or empty when unknown /
    // dead.
    std::vector<uint32_t> neighbors(uint32_t id, uint32_t level = 0) const;
    int level_of(uint32_t id) const;

    // int8 dot product. AVX2 is _mm256_maddubs_epi16(abs(a), sign(b, a)) then
    // _mm256_madd_epi16(..., 1); the scalar oracle is exact. The int32 result
    // is exact while n * 127 * 127 <= INT32_MAX (n <= ~133k).
    static int32_t dot_i8_scalar(const int8_t* a, const int8_t* b,
                                 size_t n) noexcept;
    static int32_t dot_i8_avx2(const int8_t* a, const int8_t* b,
                               size_t n) noexcept;

private:
    struct Node {
        uint32_t                          id{0};
        int                               level{-1};
        bool                              alive{false};
        std::vector<std::vector<uint32_t>> links; // links[l] valid for l <= level
    };

    const int8_t* node_vec(uint32_t node) const noexcept {
        return data_.data() + static_cast<size_t>(node) * dim_;
    }
    int32_t  score(uint32_t node, const int8_t* q) const noexcept;
    int      random_level();
    uint32_t greedy_search(const int8_t* q, uint32_t entry, int level) const;
    std::vector<std::pair<uint32_t, int32_t>> search_layer(const int8_t* q,
                                                          uint32_t entry,
                                                          size_t ef,
                                                          int level) const;
    std::vector<uint32_t> select_neighbors(
        uint32_t base, std::vector<std::pair<int32_t, uint32_t>> scored,
        size_t max_links) const;
    void prune(uint32_t node, int level, size_t cap);
    uint32_t alive_entry() const;

    Q8HnswConfig                          config_;
    uint32_t                              dim_{0};
    std::vector<Node>                     nodes_;
    std::vector<int8_t>                   data_;
    std::unordered_map<uint32_t, uint32_t> id_to_node_;
    uint32_t                              entry_{0xFFFFFFFFu};
    int                                   max_level_{-1};
    size_t                                alive_count_{0};
    uint64_t                              rng_state_{0};
};

// Deterministic XorShift64 step, exposed so tests can pin the stream.
uint64_t xorshift64_next(uint64_t& state) noexcept;

} // namespace cyber::uscwm
