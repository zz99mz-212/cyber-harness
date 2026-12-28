#pragma once

// Compile-time poison check for CW_REGEX_IN_KG
#if defined(_GLIBCXX_REGEX) || defined(_LIBCPP_REGEX) || defined(_REGEX_) || defined(_REGEX_H)
#error "CW_REGEX_IN_KG VIOLATION: regular expression headers are strictly forbidden in cyber/tesseract"
#endif

#include "cyber/core.hpp"
#include "cyber/kg.hpp"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::tesseract {

/* ============================================================================
 * Axiom 2.2 (Exact Inheritance) & Axiom 2.3 (Authority Non-Amplification)
 * 5 Distinct Authority Planes with strict lattice ordering
 * ========================================================================== */

enum class AuthorityPlane : uint8_t {
    CONTEXT   = 0,
    FACT      = 1,
    ROUTE     = 2,
    TRAINING  = 3,
    PROMOTION = 4
};

constexpr uint8_t authority_rank(AuthorityPlane plane) noexcept {
    return static_cast<uint8_t>(plane);
}

std::string_view authority_plane_name(AuthorityPlane plane) noexcept;

// Axiom 2.2: Exact inheritance check (derived matches source authority exactly)
constexpr bool is_exact_inheritance(AuthorityPlane source, AuthorityPlane derived) noexcept {
    return source == derived;
}

// Axiom 2.3: Authority non-amplification (derived can NEVER exceed source)
constexpr bool can_inherit_authority(AuthorityPlane source, AuthorityPlane derived) noexcept {
    return authority_rank(derived) <= authority_rank(source);
}

// Meet in the authority lattice: clamps requested authority to source ceiling
constexpr AuthorityPlane effective_authority(AuthorityPlane source, AuthorityPlane requested) noexcept {
    return (authority_rank(requested) <= authority_rank(source)) ? requested : source;
}

// Multi-source non-amplification check: output cannot exceed the minimum input plane
bool check_non_amplification(const std::vector<AuthorityPlane>& source_planes,
                             AuthorityPlane output_plane) noexcept;

// Axiom 2.3 / F9: Strict producer-judge separation (no self-judging)
constexpr bool validate_separation(AuthorityPlane producer_plane, AuthorityPlane judge_plane) noexcept {
    return producer_plane != judge_plane;
}

/* ============================================================================
 * Axiom 2.7 (Durable Semantic Identity) & Fine-Grained Code / HPC / GAN Types
 * ========================================================================== */

enum class EntityKind : uint8_t {
    FILE = 0,
    HEADER,
    NAMESPACE,
    CLASS,
    STRUCT,
    UNION,
    ENUM,
    TEMPLATE,
    FUNCTION,
    METHOD,
    FIELD,
    MACRO,
    TYPEDEF,
    SYMBOL_ELF,
    LOOP_HOTSPOT,
    CACHE_LINE_STRADDLE,
    SYSCALL_SITE,
    HPC_FINDING,
    GAN_FINDING,
    ANTIBODY
};

std::string_view entity_kind_name(EntityKind kind) noexcept;

enum class RelationKind : uint8_t {
    INCLUDES = 0,
    DEFINES,
    HAS_FIELD,
    HAS_METHOD,
    INHERITS,
    CALLS,
    USES_TYPE,
    STRADDLES_CACHE_LINE,
    MISSED_VECTORIZATION,
    IO_IN_LOOP,
    ALLOC_IN_LOOP,
    DETECTED_BY_GAN,
    MITIGATED_BY_ANTIBODY
};

std::string_view relation_kind_name(RelationKind kind) noexcept;

/* Stable 128-bit (with 64-bit short view) durable semantic EntityId.
 * Derived deterministically from (EntityKind, canonical semantic_key) via SHA-256,
 * so it survives file moves, formatting edits, and re-parses. */
struct EntityId {
    uint64_t hi = 0;
    uint64_t lo = 0;

    static EntityId from_semantic_key(EntityKind kind, std::string_view semantic_key) noexcept;

    constexpr bool     is_valid() const noexcept { return (hi | lo) != 0; }
    constexpr uint64_t short_id() const noexcept { return hi; }
    std::string        to_hex() const;

    constexpr auto operator<=>(const EntityId&) const noexcept = default;
    constexpr bool operator==(const EntityId&) const noexcept  = default;
};

/* ============================================================================
 * Axiom 2.5 (Sparse Bounded Materialization)
 * Sparse 4D-24D 6-tile coordinate substrate + adaptive dimension selector
 * ========================================================================== */

struct Coord24D {
    static constexpr uint8_t  kMinDim = 4;
    static constexpr uint8_t  kMaxDim = 24;
    static constexpr uint32_t kMask24 = 0x00FFFFFFu;

    uint32_t                coords_mask      = 0;     // Bit i in [0,23]: hypercube parity coordinate on axis i
    uint32_t                active_axes_mask = 0xFu;  // Bit i in [0,23]: whether axis i is active
    std::array<int16_t, 24> axis_values{};            // Sparse coordinate values per axis
    uint8_t                 active_dim       = 4;     // Active dimension D in [4, 24]

    static constexpr uint8_t clamp_dim(uint8_t d) noexcept {
        if (d < kMinDim) return kMinDim;
        if (d > kMaxDim) return kMaxDim;
        return d;
    }

    // Gray/XOR hypercube neighbor along axis: neighbor(x, axis) = x ^ (1u << axis)
    static constexpr uint32_t neighbor(uint32_t x, uint8_t axis) noexcept {
        if (axis >= kMaxDim) return x & kMask24;
        return (x ^ (1u << axis)) & kMask24;
    }

    // Number of 2D coordinate planes P(D) = D * (D - 1) / 2 (e.g., P(4) = 6 tiles, P(24) = 276)
    static constexpr uint32_t plane_count(uint8_t dim) noexcept {
        const uint32_t d = static_cast<uint32_t>(clamp_dim(dim));
        return (d * (d - 1u)) / 2u;
    }

    // Active dimension mask with lowest active_dim bits set
    static constexpr uint32_t dim_mask(uint8_t dim) noexcept {
        const uint8_t d = clamp_dim(dim);
        return (d == 24) ? kMask24 : ((1u << d) - 1u);
    }

    Coord24D neighbor_on(uint8_t axis) const noexcept;
    void     set_axis(uint8_t axis, int16_t value) noexcept;
    uint32_t tile_id(uint8_t target_dim = 0) const noexcept;
};

struct DeltaMetrics {
    double dq = 0.0; // Query / structural complexity delta
    double dc = 0.0; // Coupling / connectivity delta
    double dm = 0.0; // Memory / materialization pressure (0.0..1.0+)
    double di = 0.0; // Interaction / cross-plane delta
    double dl = 0.0; // Latency / loss-budget pressure (0.0..1.0+)
};

struct DimensionSelection {
    uint8_t     selected_dim   = 4;
    uint32_t    planes         = 6;
    bool        fell_back_to_4d = false;
    bool        paged_mode     = false;
    std::string mode_label;
};

// Adaptive dimension selector with automatic graceful fallback: d -> 4 -> paged
DimensionSelection select_dimension(const DeltaMetrics& metrics,
                                    size_t current_materialized_tiles = 0,
                                    size_t max_materialized_tiles = 4096);

/* ============================================================================
 * Core Graph Entities, Edges, Deltas & Immutable Generation Snapshots
 * ========================================================================== */

struct TesseractEntity {
    EntityId                           id{};
    EntityKind                         kind = EntityKind::FUNCTION;
    std::string                        semantic_key;
    std::string                        display_name;
    std::string                        location_hint; // Non-identifying path/line metadata
    Coord24D                           coord{};
    AuthorityPlane                     plane = AuthorityPlane::FACT;
    std::map<std::string, std::string> attributes;    // Ordered for canonical hashing
    bool                               tombstoned = false;

    static TesseractEntity make(EntityKind kind,
                                std::string_view semantic_key,
                                std::string_view display_name = "",
                                AuthorityPlane plane = AuthorityPlane::FACT,
                                Coord24D coord = {});
};

struct TesseractEdge {
    EntityId       src{};
    EntityId       dst{};
    RelationKind   kind  = RelationKind::CALLS;
    AuthorityPlane plane = AuthorityPlane::FACT;
    double         weight = 1.0;
    std::string    evidence_sha256;

    bool operator==(const TesseractEdge& other) const noexcept;
    bool operator<(const TesseractEdge& other) const noexcept;
};

struct TesseractDelta {
    std::optional<uint64_t>      expected_base_generation;
    AuthorityPlane               producer_plane = AuthorityPlane::FACT;
    std::vector<TesseractEntity> upsert_entities;
    std::vector<EntityId>        tombstone_entities;
    std::vector<TesseractEdge>   upsert_edges;
    std::vector<TesseractEdge>   remove_edges;
    DeltaMetrics                 metrics{};
};

struct CommitResult {
    bool               ok            = false;
    uint64_t           generation_id = 0;
    std::string        generation_sha256;
    DimensionSelection dim_selection{};
    std::string        error;
};

struct GenerationSnapshot {
    uint64_t                          generation_id        = 0;
    uint64_t                          parent_generation_id = 0;
    std::string                       parent_sha256;
    std::string                       generation_sha256;
    uint8_t                           active_dim           = 4;
    bool                              paged_mode           = false;
    std::map<EntityId, TesseractEntity> entities;
    std::vector<TesseractEdge>        edges;
    std::set<uint32_t>                materialized_tiles;
    size_t                            spilled_entities     = 0;
};

/* ============================================================================
 * Axiom 2.6 (Projection Separation with Explicit Loss Receipt L)
 * ========================================================================== */

struct ProjectionLossReceipt {
    uint64_t    source_generation_id = 0;
    std::string source_sha256;
    uint8_t     source_dim           = 4;
    uint8_t     target_dim           = 4;
    size_t      total_entities       = 0;
    size_t      emitted_entities     = 0;
    size_t      dropped_entities     = 0;
    size_t      dropped_edges        = 0;
    size_t      truncated_fields     = 0;
    bool        lossless             = true;
    std::string receipt_sha256;
};

struct ProjectedView {
    bool                         ok           = true;
    std::string                  error;
    AuthorityPlane               source_plane = AuthorityPlane::FACT;
    AuthorityPlane               view_plane   = AuthorityPlane::CONTEXT;
    std::vector<TesseractEntity> entities;
    std::vector<TesseractEdge>   edges;
    std::optional<EntityId>      next_cursor;
    bool                         has_more     = false;
    std::string                  prompt_text;
    ProjectionLossReceipt        loss_receipt{};
};

/* ============================================================================
 * Promotion Gate (F12) & Freshness Guard (F11)
 * ========================================================================== */

struct PromotionGateRequest {
    AuthorityPlane producer_plane       = AuthorityPlane::TRAINING;
    AuthorityPlane judge_plane          = AuthorityPlane::PROMOTION;
    uint64_t       source_generation_id = 0;
    std::string    source_sha256;
    std::string    evidence_sha256;
    std::string    rationale;
};

struct PromotionGateResult {
    bool        approved = false;
    std::string reason;
    std::string decision_sha256;
};

struct FreshReadCheck {
    bool        fresh = false;
    uint64_t    current_generation_id = 0;
    std::string current_sha256;
    std::string error;
};

/* ============================================================================
 * Axiom 2.1 (Unique Root) & Theorem 2.8: TesseractUniverseRoot
 * ========================================================================== */

class TesseractUniverseRoot {
public:
    explicit TesseractUniverseRoot(size_t max_materialized_tiles = 4096);
    ~TesseractUniverseRoot();

    // Axiom 2.1: Non-copyable single authoritative root
    TesseractUniverseRoot(const TesseractUniverseRoot&)            = delete;
    TesseractUniverseRoot& operator=(const TesseractUniverseRoot&) = delete;
    TesseractUniverseRoot(TesseractUniverseRoot&&)                 = delete;
    TesseractUniverseRoot& operator=(TesseractUniverseRoot&&)      = delete;

    // Root identity & immutable generation accessors
    const std::string& root_id() const noexcept { return root_id_; }
    uint64_t           current_generation_id() const noexcept;
    const std::string& current_sha256() const noexcept;
    size_t             generation_count() const noexcept;
    size_t             max_materialized_tiles() const noexcept { return max_materialized_tiles_; }
    size_t             materialized_tile_count() const noexcept;
    uint8_t            active_dimension() const noexcept;
    bool               is_paged_mode() const noexcept;

    std::shared_ptr<const GenerationSnapshot> head() const noexcept;
    std::shared_ptr<const GenerationSnapshot> get_generation(uint64_t generation_id) const noexcept;

    // Axiom 2.4: Deterministic canonical state transition
    CommitResult commit_delta(const TesseractDelta& delta);

    // Applies a delta to the current head IN PLACE, advancing its generation id
    // and digest but keeping one generation. Safe only when the caller owns the
    // root exclusively (startup replay / first sync with no readers); a pinned
    // head is refused with RED:head-pinned instead of being mutated.
    CommitResult apply_delta_in_place(const TesseractDelta& delta);

    // Axiom 2.6: Projection separation with explicit ProjectionLossReceipt
    ProjectedView project_to_view(AuthorityPlane target_plane,
                                  uint8_t target_dim = 4,
                                  std::optional<uint64_t> pinned_generation_id = std::nullopt,
                                  size_t max_entities = 0,
                                  std::optional<EntityKind> kind_filter = std::nullopt,
                                  AuthorityPlane source_ceiling = AuthorityPlane::PROMOTION) const;

    ProjectedView project_for_prompt(size_t max_chars,
                                     uint8_t target_dim = 4,
                                     std::optional<uint64_t> pinned_generation_id = std::nullopt) const;

    ProjectedView project_keyset_page(std::optional<EntityId> after_entity_id,
                                      size_t page_size,
                                      AuthorityPlane target_plane = AuthorityPlane::FACT,
                                      std::optional<uint64_t> pinned_generation_id = std::nullopt) const;

    // F11: Stale-read verification against current authoritative head
    FreshReadCheck verify_fresh_read(uint64_t observed_generation_id,
                                     std::string_view observed_sha256) const;

    // F12: Promotion gate requiring evidence + producer/judge separation
    PromotionGateResult evaluate_promotion_gate(const PromotionGateRequest& req) const;

private:
    std::shared_ptr<const GenerationSnapshot> resolve_snapshot(
        std::optional<uint64_t> pinned_generation_id,
        std::string& out_error) const;

    static std::string compute_generation_merkle_sha256(const GenerationSnapshot& snap);
    static std::string compute_receipt_sha256(const ProjectionLossReceipt& receipt,
                                              const std::vector<TesseractEntity>& emitted);

    std::string                                            root_id_;
    size_t                                                 max_materialized_tiles_ = 4096;
    std::vector<std::shared_ptr<const GenerationSnapshot>> generations_;
};

/* ============================================================================
 * 12 Falsifiers (F1-F12) & Honest C0-C5 Maturity Evaluator
 * ========================================================================== */

enum class FalsifierId : uint8_t {
    F1_ROOT_UNIQUENESS = 1,
    F2_EXACT_INHERITANCE = 2,
    F3_NON_AMPLIFICATION = 3,
    F4_DETERMINISTIC_REPLAY = 4,
    F5_SPARSE_BOUND = 5,
    F6_PROJECTION_LOSS_RECEIPT = 6,
    F7_DURABLE_IDENTITY = 7,
    F8_KEYSET_NO_DRIFT = 8,
    F9_PRODUCER_JUDGE_SPLIT = 9,
    F10_DIM_FALLBACK_4D_PAGED = 10,
    F11_STALE_READ_REJECT = 11,
    F12_PROMOTION_GATE_EVIDENCE = 12
};

std::string_view falsifier_name(FalsifierId id) noexcept;

struct FalsifierResult {
    FalsifierId id     = FalsifierId::F1_ROOT_UNIQUENESS;
    std::string name;
    bool        passed = false;
    std::string evidence;
};

struct FalsifierReport {
    std::vector<FalsifierResult> results;
    size_t                       passed_count              = 0;
    size_t                       total_count               = 12;
    bool                         continuous_audit_verified = false;

    bool all_passed() const noexcept {
        return total_count == 12 && passed_count == 12 && results.size() == 12;
    }

    bool has_verified_evidence() const noexcept;
    bool passed(FalsifierId id) const noexcept;
};

enum class MaturityLevel : uint8_t {
    C0 = 0,
    C1 = 1,
    C2 = 2,
    C3 = 3,
    C4 = 4,
    C5 = 5
};

std::string_view maturity_level_name(MaturityLevel level) noexcept;

class FalsifierSuite {
public:
    static FalsifierReport run_all(TesseractUniverseRoot& root);
};

// Honest C0-C5 maturity evaluator: never claims C4 or C5 unless all 12 falsifiers
// pass with non-empty verified evidence.
MaturityLevel evaluate_maturity(const FalsifierReport& report) noexcept;

} // namespace cyber::tesseract

template <>
struct std::hash<cyber::tesseract::EntityId> {
    size_t operator()(const cyber::tesseract::EntityId& id) const noexcept {
        return static_cast<size_t>(id.hi ^ (id.lo * 0x9E3779B97F4A7C15ull));
    }
};
