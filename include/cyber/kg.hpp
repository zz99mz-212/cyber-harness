#pragma once

// Compile-time poison check for CW_REGEX_IN_KG
#if defined(_GLIBCXX_REGEX) || defined(_LIBCPP_REGEX) || defined(_REGEX_) || defined(_REGEX_H)
#error "CW_REGEX_IN_KG VIOLATION: regular expression headers are strictly forbidden in cyber/kg"
#endif

#include "cyber/core.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::kg {

/* 15 Canonical Lowercase Relation Families (Plan 04 §1.2) */
enum class RelationFamily : uint8_t {
    Structural   = 0,
    Functional   = 1,
    Causal       = 2,
    Temporal     = 3,
    Provenance   = 4,
    Identity     = 5,
    Conditional  = 6,
    Quantitative = 7,
    Spatial      = 8,
    Taxonomic    = 9,
    Epistemic    = 10,
    Modal        = 11,
    Mereological = 12,
    Operational  = 13,
    HpcControl   = 14,
    Count        = 15
};

inline constexpr std::array<std::string_view, 15> kCanonicalRelationFamilies = {
    "structural",
    "functional",
    "causal",
    "temporal",
    "provenance",
    "identity",
    "conditional",
    "quantitative",
    "spatial",
    "taxonomic",
    "epistemic",
    "modal",
    "mereological",
    "operational",
    "hpc_control"
};

std::string_view relation_family_name(RelationFamily fam) noexcept;
std::optional<RelationFamily> parse_relation_family(std::string_view name) noexcept;
bool is_canonical_relation_family(std::string_view name) noexcept;

/* Toy fixture guard (CW_TOY_HUB_FIXTURE) */
bool is_toy_fixture_name(std::string_view name) noexcept;

/* Supported languages for zero-regex native incremental lexer/parser */
enum class SourceLanguage : uint8_t {
    Unknown   = 0,
    Cpp       = 1,
    Python    = 2,
    Rust      = 3,
    CSharp    = 4,
    Sql       = 5,
    Xaml      = 6,
    BuildFile = 7,
    /* Appended: never renumber the above (persisted in KG rows). */
    TypeScript = 8,
    JavaScript = 9,
    Go         = 10,
    Java       = 11,
    /* Next-generation workspace languages (appended, never renumbered). */
    Ruby       = 12,
    Php        = 13,
    Kotlin     = 14,
    Swift      = 15,
    Scala      = 16,
    Lua        = 17,
    Zig        = 18,
    Haskell    = 19
};

SourceLanguage detect_language(std::string_view path) noexcept;

struct AstSpan {
    uint32_t start_byte = 0;
    uint32_t end_byte   = 0;
    uint32_t start_line = 1;
    uint32_t end_line   = 1;
};

enum class TokenKind : uint8_t {
    Identifier,
    Keyword,
    StringLiteral,
    CharLiteral,
    Number,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Semicolon,
    Colon,
    DoubleColon,
    Comma,
    Dot,
    Arrow,
    Hash,
    At,
    Equals,
    Operator,
    Newline,
    Eof
};

struct Token {
    TokenKind kind       = TokenKind::Eof;
    uint32_t  offset     = 0;
    uint32_t  length     = 0;
    uint32_t  line       = 1;
    uint32_t  col        = 1;
};

struct ExtractedSymbol {
    std::string    cid;
    std::string    kind;       // "function", "struct", "class", "include", "sql_table", "xaml_binding", "build_target", "pinvoke", "property", ...
    std::string    name;
    std::string    qname;
    std::string    path;
    std::string    usr;
    SourceLanguage lang        = SourceLanguage::Unknown;
    AstSpan        span{};
    uint64_t       wl_hash     = 0;
    uint32_t       token_cost  = 8;
    uint8_t        mit_layer   = 4;
    bool           is_extern_c = false;
    std::string    extra_tag;  // e.g. library name, SQL table name, XAML property, etc.
};

struct ExtractedEdge {
    std::string    src_qname;
    std::string    dst_qname;
    RelationFamily family        = RelationFamily::Structural;
    std::string    relation_name;
    AstSpan        span{};
    float          weight        = 1.0f;
};

struct AstHole {
    std::string kind;
    AstSpan     span{};
};

struct ParseResult {
    std::string                  repo;
    std::string                  path;
    SourceLanguage               lang          = SourceLanguage::Unknown;
    std::string                  parser_source = "native_recursive_descent_v2";
    std::vector<ExtractedSymbol> symbols;
    std::vector<ExtractedEdge>   edges;
    std::vector<AstHole>         holes;
    uint32_t                     token_count   = 0;
    double                       parse_us      = 0.0;
    bool                         incremental   = false;
};

/* Deterministic symbol CID: SHA256(repo|kind|qname|path|usr)[:16] */
std::string compute_symbol_cid(std::string_view repo,
                               std::string_view kind,
                               std::string_view qname,
                               std::string_view path,
                               std::string_view usr);

/* Hand-written zero-regex tokenizer */
std::vector<Token> tokenize_source(std::string_view src, SourceLanguage lang);

/* Zero-regex native incremental AST ingestor */
class AstIngestor {
public:
    AstIngestor() = default;

    ParseResult parse_file(std::string_view repo,
                           std::string_view path,
                           std::string_view content,
                           SourceLanguage lang = SourceLanguage::Unknown) const;

    ParseResult parse_incremental(std::string_view repo,
                                  std::string_view path,
                                  const ParseResult& previous,
                                  std::string_view new_content,
                                  uint32_t edit_start_byte,
                                  uint32_t edit_old_len,
                                  uint32_t edit_new_len,
                                  SourceLanguage lang = SourceLanguage::Unknown) const;
};

/* ============================================================================
 * HyperKG, Counterfactual Blast Radius, Crash Antibodies & CognitivePacket
 * ========================================================================== */

struct KgNode {
    uint32_t       id            = 0;
    std::string    cid;
    std::string    kind;
    std::string    name;
    std::string    qname;
    std::string    path;
    std::string    usr;
    SourceLanguage lang          = SourceLanguage::Unknown;
    AstSpan        span{};
    uint64_t       wl_hash       = 0;
    uint32_t       token_cost    = 8;
    uint8_t        mit_layer     = 4; // 0..7 lower-triangular axiomatic layer (V49)
    bool           is_extern_c   = false;
    std::string    extra_tag;
    bool           tombstoned    = false;
    uint64_t       valid_from_ns = 0;
    uint64_t       valid_to_ns   = 0;
};

/* Edge assertion metadata (Plan 04 §7.2; R36 S01/S04).
 *
 * Every edge is an *assertion*: a claim made by a producer, with a confidence,
 * a content-addressed evidence digest and the generation it was made in.
 *
 *   producer         who asserted the edge ("lsp", "treesitter", "buildgraph",
 *                    "linker", "heuristic", ...). Empty == NODATA:provenance-absent.
 *   confidence       Q16 fixed point in [0, 65536]; 65536 == 1.0.
 *   evidence_sha256  SHA-256 of the evidence payload; empty == NODATA:evidence-absent.
 *   generation       logical generation of the assertion; 0 == unstamped legacy.
 *
 * Appended to KgEdge.  Never renumber the persisted fields above it. */
struct EdgeAssertion {
    std::string producer;
    uint32_t    confidence     = 0; // Q16: 65536 == 1.0
    std::string evidence_sha256;
    uint32_t    generation     = 0;
};

struct KgEdge {
    uint32_t       src           = 0;
    uint32_t       dst           = 0;
    RelationFamily family        = RelationFamily::Structural;
    uint16_t       relation_id   = 0;
    std::string    relation_name;
    float          weight        = 1.0f;
    /* Appended: winning assertion for this edge (see EdgeAssertion). */
    EdgeAssertion  assertion{};
};

/* Disposition of an asserted edge.  Equal-generation disagreement is a typed
 * conflict (ConflictEqualGeneration), never a silent pick. */
enum class AssertionVerdict : uint8_t {
    Accepted             = 0, // new logical edge (or unstamped legacy append)
    Superseded           = 1, // higher generation replaced the incumbent
    Duplicate            = 2, // same generation + same producer/confidence/evidence
    ConflictEqualGeneration = 3, // same generation, different evidence: typed conflict
    StaleGeneration      = 4, // lower generation: recorded in history, incumbent kept
    Rejected             = 5  // invalid endpoints / relation family
};

struct AssertionOutcome {
    AssertionVerdict verdict    = AssertionVerdict::Rejected;
    uint32_t         edge_index = 0xFFFFFFFFu;
};

struct EdgeConflict {
    uint32_t      edge_index = 0;
    EdgeAssertion incumbent{};
    EdgeAssertion challenger{};
};

/* A generation-pinned edge view.  `edges` holds, for every logical edge that
 * existed at `generation`, the winning assertion with generation <= pin. */
struct EdgeSnapshot {
    uint32_t            generation = 0;
    std::vector<KgEdge> edges;
    std::string         sha256_pin;
};

enum class HyperedgeKind : uint8_t {
    CAbiToCSharpLibraryImport = 0,
    SqlDdlToSqlQuery          = 1,
    XamlBindingToViewModel    = 2,
    BuildTargetToTestOracle   = 3
};

struct ContractHyperedge {
    uint32_t              id = 0;
    HyperedgeKind         kind = HyperedgeKind::CAbiToCSharpLibraryImport;
    std::string           contract_name;
    std::vector<uint32_t> participants;
    std::string           sha256_pin;
};

/* Typed refusal for add_hyperedge_typed().  Each malformed-hyperedge reason is
 * a real enum value, never a sentinel reinterpreted.  The legacy
 * add_hyperedge() adapter maps every value other than None to UINT32_MAX. */
enum class HyperedgeRefusal : uint8_t {
    None = 0,
    InvalidKind,
    NoParticipants,
    UnknownParticipant,
    TombstonedParticipant,
    RepeatedParticipant
};

struct CrashAntibody {
    std::string antibody_id;
    std::string target_cid;
    std::string failure_kind;      // e.g. "compile_error", "z3_counterexample", "mull_mutant", "sabotage_block"
    std::string signature_summary;
    std::string fix_constraint;
    uint64_t    created_ns = 0;
    uint32_t    hit_count  = 1;
};

struct AxiomaticViolation {
    uint32_t src_id    = 0;
    uint32_t dst_id    = 0;
    uint8_t  src_layer = 0;
    uint8_t  dst_layer = 0;
};

struct BlastRadiusResult {
    uint32_t                        root_id = 0;
    uint32_t                        max_hops = 3;
    std::vector<uint32_t>           impacted_nodes;
    std::vector<uint32_t>           hop_counts;
    std::vector<uint32_t>           impacted_hyperedges;
    std::vector<AxiomaticViolation> axiomatic_violations;
    bool                            v49_ok     = true;
    double                          elapsed_us = 0.0;
};

struct RankedContextNode {
    uint32_t    node_id     = 0;
    std::string cid;
    std::string qname;
    std::string path;
    int32_t     ppr_q16     = 0;
    double      score       = 0.0; // ppr / log(token_cost)
    uint32_t    token_cost  = 0;
};

struct CognitivePacket {
    std::string                    target_cid;
    uint32_t                       token_budget     = 0;
    uint32_t                       tokens_used      = 0;
    std::vector<RankedContextNode> ranked_nodes;
    std::vector<uint32_t>          callers;
    std::vector<uint32_t>          callees;
    BlastRadiusResult              blast_radius;
    std::vector<CrashAntibody>     antibodies;
    std::string                    sha256_pin;
};

class HyperKG {
public:
    HyperKG() = default;

    // Returns node_id, or UINT32_MAX if rejected (e.g. toy fixture)
    uint32_t add_node(const KgNode& node);
    // Legacy entry point.  `assertion` is optional; generation 0 keeps the
    // historical append-only behaviour.  A stamped assertion routes through
    // assert_edge() (supersede / typed conflict).
    bool     add_edge(uint32_t src, uint32_t dst, RelationFamily family,
                      std::string_view relation_name, uint16_t relation_id = 0, float weight = 1.0f,
                      EdgeAssertion assertion = {});
    bool     tombstone_node(uint32_t node_id);

    // Assertion-aware edge insertion.  Higher generation wins; equal generation
    // with different evidence is a typed conflict (never a silent pick); lower
    // generation is appended to history but cannot win.
    AssertionOutcome assert_edge(uint32_t src, uint32_t dst, RelationFamily family,
                                 std::string_view relation_name,
                                 const EdgeAssertion& assertion,
                                 uint16_t relation_id = 0, float weight = 1.0f);

    /* Stamp provenance onto an already-ingested edge (same supersede/conflict
     * rules as assert_edge).  No layout change: producers that learn the
     * assertion after ingestion use this instead of re-ingesting. */
    bool stamp_edge_assertion(uint32_t edge_index, const EdgeAssertion& assertion);

    // Append-only assertion history for one edge (arrival order).
    std::vector<EdgeAssertion> assertion_history(uint32_t edge_index) const;
    // Winning assertion at or before a generation, if the edge existed then.
    std::optional<EdgeAssertion> assertion_at(uint32_t edge_index, uint32_t generation) const;
    // Generation-pinned, deterministic snapshot (sorted canonical pin).
    EdgeSnapshot snapshot_at_generation(uint32_t generation) const;

    uint32_t current_generation() const noexcept { return current_generation_; }
    const std::vector<EdgeConflict>& assertion_conflicts() const noexcept { return assertion_conflicts_; }

    // Bulk ingestion from AstIngestor::parse_file
    size_t ingest_parse_result(const ParseResult& parsed);

    // Cross-language contract hyperedges
    // Legacy sentinel entry point: returns the stored id, or UINT32_MAX when
    // the hyperedge is refused (see add_hyperedge_typed for the reason).
    uint32_t add_hyperedge(HyperedgeKind kind, std::string_view contract_name,
                           const std::vector<uint32_t>& participants);
    // Typed variant over the same single validation path: on success the
    // stored id, otherwise the distinct HyperedgeRefusal reason.
    std::expected<uint32_t, HyperedgeRefusal> add_hyperedge_typed(
        HyperedgeKind kind, std::string_view contract_name,
        const std::vector<uint32_t>& participants);
    size_t   link_cross_language_contracts();

    // Crash-antibody memory
    std::string record_crash_antibody(std::string_view target_cid,
                                      std::string_view failure_kind,
                                      std::string_view signature_summary,
                                      std::string_view fix_constraint);
    std::vector<CrashAntibody> get_antibodies_for_cid(std::string_view target_cid) const;

    // Build/refresh CSR adjacency for fast AVX2 BFS & PPR
    void rebuild_csr();

    // Full-fanout Counterfactual Blast Radius (AVX2 bitset BFS + MIT V49 check)
    BlastRadiusResult counterfactual_blast_radius_avx2(uint32_t root_id, uint32_t max_hops = 3);
    BlastRadiusResult counterfactual_blast_radius_scalar(uint32_t root_id, uint32_t max_hops = 3);

    // Bit-identical Q16 Personalized PageRank (AVX2 vs scalar twin)
    std::vector<int32_t> personalized_pagerank_q16_avx2(uint32_t seed_id, uint32_t iterations = 12,
                                                        int32_t alpha_q16 = 9830);
    std::vector<int32_t> personalized_pagerank_q16_scalar(uint32_t seed_id, uint32_t iterations = 12,
                                                          int32_t alpha_q16 = 9830);

    // Unified CognitivePacket compiler
    CognitivePacket compile_cognitive_packet(std::string_view target_cid, uint32_t token_budget);

    // Lookups & telemetry
    std::optional<uint32_t> find_by_cid(std::string_view cid) const;
    std::optional<uint32_t> find_by_qname(std::string_view qname) const;
    size_t live_node_count() const noexcept;
    size_t total_node_count() const noexcept { return nodes_.size(); }
    size_t edge_count() const noexcept { return edges_.size(); }
    size_t hyperedge_count() const noexcept { return hyperedges_.size(); }
    size_t count_toy_fixture_nodes() const noexcept;

    const KgNode& node(uint32_t id) const { return nodes_[id]; }
    const std::vector<KgNode>& nodes() const noexcept { return nodes_; }
    const std::vector<KgEdge>& edges() const noexcept { return edges_; }
    const std::vector<ContractHyperedge>& hyperedges() const noexcept { return hyperedges_; }
    const std::vector<uint32_t>& csr_offsets() const noexcept { return csr_offsets_; }
    const std::vector<uint32_t>& csr_targets() const noexcept { return csr_targets_; }

private:
    struct EdgeKey {
        uint32_t       src = 0;
        uint32_t       dst = 0;
        RelationFamily family = RelationFamily::Structural;
        std::string    relation_name;

        bool operator==(const EdgeKey& other) const noexcept {
            return src == other.src && dst == other.dst &&
                   family == other.family && relation_name == other.relation_name;
        }
    };
    struct EdgeKeyHash {
        size_t operator()(const EdgeKey& k) const noexcept {
            size_t h = static_cast<size_t>(k.src) * 0x9E3779B97F4A7C15ULL;
            h ^= static_cast<size_t>(k.dst) + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
            h ^= static_cast<size_t>(k.family) + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
            h ^= std::hash<std::string>{}(k.relation_name) + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
            return h;
        }
    };

    std::vector<KgNode>                            nodes_;
    std::vector<KgEdge>                            edges_;
    std::vector<ContractHyperedge>                 hyperedges_;
    std::unordered_map<std::string, uint32_t>      cid_to_id_;
    std::unordered_map<std::string, uint32_t>      qname_to_id_;
    std::unordered_map<std::string, std::vector<CrashAntibody>> antibodies_;

    // Assertion ledger: one append-only history per edge index, plus the
    // canonical (src,dst,family,relation_name) -> first edge index map.
    std::unordered_map<EdgeKey, uint32_t, EdgeKeyHash> edge_key_to_index_;
    std::vector<std::vector<EdgeAssertion>>            edge_assertion_history_;
    std::vector<EdgeConflict>                         assertion_conflicts_;
    uint32_t                                          current_generation_ = 0;

    // CSR representation (forward + reverse for blast radius / callers)
    bool                  csr_dirty_ = true;
    std::vector<uint32_t> csr_offsets_;
    std::vector<uint32_t> csr_targets_;
    std::vector<uint32_t> rev_offsets_;
    std::vector<uint32_t> rev_targets_;
    std::vector<std::vector<uint32_t>> node_hyperedges_;
};

/* ============================================================================
 * Zero-LLM Deterministic Refactoring Actuator (KG-04)
 *
 * An edit is a typed transformation with proof obligations, not a text patch:
 *
 *   AST/KG-derived byte edits -> preconditions -> scratch apply ->
 *   compile gate -> atomic all-or-nothing write -> SHA-bound receipt.
 *
 * No regex is ever used to locate an edit.
 * ========================================================================== */

enum class RefactorOpKind : uint8_t {
    RenameSymbol    = 0,
    ExtractFunction = 1,
    ChangeSignature = 2,
    MoveMember      = 3
};

std::string_view refactor_op_kind_name(RefactorOpKind kind) noexcept;

/* One byte-exact edit.  `start`/`length` are offsets into the pristine file. */
struct RefactorEdit {
    std::string file;         // relative to workspace_root
    uint32_t    start  = 0;
    uint32_t    length = 0;
    std::string replacement;
    std::string rationale;    // AST/KG provenance; never a regex match
};

/* Typed refusal: why a plan was rejected or a transaction rolled back. */
enum class RefactorRefusal : uint8_t {
    None = 0,
    EmptyWorkspace,
    WorkspaceMissing,
    NothingToDo,
    InvalidIdentifier,
    UnknownSymbol,
    AmbiguousSymbol,
    NameCollision,
    ReferenceNotFound,
    TargetNotFound,
    CapturesLocal,
    EditOverlap,
    EditOutOfRange,
    ScratchFailed,
    CompileFailed,
    AtomicWriteFailed,
    VerificationFailed,
    /* Appended (Plan 30 W2). Values above are never renumbered. */
    StaleAnchor,     // a site's pre-image changed after planning; all writes rolled back
    AlreadyApplied   // the plan's post-state already holds; re-apply is a no-op
};

std::string_view refactor_refusal_name(RefactorRefusal r) noexcept;

struct RefactorOp {
    RefactorOpKind kind = RefactorOpKind::RenameSymbol;

    /* RenameSymbol / ChangeSignature / MoveMember: the symbol under edit. */
    std::string old_symbol;
    std::string new_symbol;

    /* ChangeSignature: parameter-list text, parentheses included. */
    std::string old_signature;
    std::string new_signature;

    /* ExtractFunction: source file and byte selection. */
    std::string file;
    uint32_t    selection_start = 0;
    uint32_t    selection_end   = 0;

    /* MoveMember: destination file (empty == same file). */
    std::string target_file;

    /* RenameSymbol: also rewrite whole-word matches inside string literals
     * and comments.  Default false: identifiers only. */
    bool rename_in_strings_and_comments = false;
};

struct RefactorPlan {
    std::string workspace_root;

    /* Typed ops.  When empty, the legacy single-op fields below are used. */
    std::vector<RefactorOp> ops;

    /* Legacy single-op form (kept for source compatibility). */
    std::string old_rel_path;
    std::string new_rel_path;
    std::string old_symbol;
    std::string new_symbol;
    std::function<bool()> verify_hook;

    /* Compile gate.  `compile_command` is a shell template expanded with:
     *   {root}  scratch workspace root
     *   {files} changed files (absolute, scratch paths)
     *   {file}  first changed file
     * When empty the compile gate is skipped
     * (NODATA:compile-not-requested). */
    std::string compile_command;
};

struct RefactorFileReceipt {
    std::string path;          // relative to workspace_root
    std::string before_sha256;
    std::string after_sha256;
    uint32_t    edits_applied = 0;
};

struct RefactorReceipt {
    std::vector<std::string>         ops;       // canonical op list
    std::vector<RefactorFileReceipt> files;
    std::string                     plan_sha256;
    bool                            compile_requested = false;
    bool                            compile_ok        = false;
    int                             compile_exit_code = 0;
    std::string                     compile_output;
    bool                            applied     = false;
    bool                            rolled_back = false;
    RefactorRefusal                 refusal     = RefactorRefusal::None;
    std::string                     refusal_detail;
    /* Post-state verification (Plan 30 W2): the AST digest is computed over
     * the canonical structural lines of every edited file, before and after
     * the write; the apply is verified only when the diff is exactly the
     * intended one. */
    std::string                     ast_digest_before;
    std::string                     ast_digest_after;
    bool                            post_state_verified = false;
    bool                            idempotent_noop     = false;
};

struct RefactorReport {
    bool                     success          = false;
    bool                     rolled_back      = false;
    uint32_t                 llm_calls_made   = 0; // Strictly 0
    uint32_t                 files_modified   = 0;
    uint32_t                 includes_updated = 0;
    uint32_t                 symbols_updated  = 0;
    std::vector<std::string> touched_files;
    std::string              error_message;

    RefactorRefusal           refusal = RefactorRefusal::None;
    std::vector<RefactorEdit> edits;
    RefactorReceipt           receipt;

    /* Rollback capability.  Holds the exact pre-apply bytes; calling it
     * restores every touched file byte-for-byte.  Empty when nothing was
     * written. */
    std::function<bool()>     rollback;
};

class RefactorActuator {
public:
    RefactorActuator() = default;

    /* Plan only: AST/KG-derived edits plus preconditions.  Never writes. */
    RefactorReport build_plan(const RefactorPlan& plan) const;

    /* Plan -> validate -> scratch apply -> compile gate -> atomic write.
     * All-or-nothing: on any failure nothing is written and the reason is
     * typed in `report.refusal`. */
    RefactorReport execute(const RefactorPlan& plan) const;
};

} // namespace cyber::kg
