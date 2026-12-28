#pragma once

// USCWM Plan 31 Wave 9 - lane L9.2: P3 evolutionary git change-coupling and
// P4 three-stage Type 1-4 clone engine.
//
// P3 (change_coupling.cpp)
//   Incremental `git log --numstat --name-only` parsing -> sparse symmetric
//   co-change CSR, coupling = co / max(c_a, c_b), exact/erf binomial
//   upper-tail p-value, directory coupling aggregation and
//   Hotspot = norm(churn) * norm(cognitive_cc). Giant merge commits (k > cap,
//   default 100) only contribute co-change pairs among their first `cap`
//   sorted paths, so pair enumeration stays bounded by O(C * cap^2).
//
// P4 (clone_engine.cpp)
//   Stage 1: one bottom-up Merkle pass over the AST producing T1 (exact),
//            T2 (identifier-normalized) and T3 (identifier + literal
//            normalized) subtree hashes.
//   Stage 2: 64-hash MinHash signatures (AVX2 8-lane _mm256_min_epu32 update
//            with a bit-exact scalar oracle) + 32x2 LSH banding + SA-IS
//            suffix array / Kasai O(n) LCP token-sequence matching.
//   Stage 3: weighted Zhang-Shasha tree edit distance (TED) verification on
//            the LSH candidates only.
//
// Every AVX2 kernel has a scalar oracle. The MinHash lanes are integer
// operations (xor / shift / 32-bit multiply / unsigned min), so parity is
// bit-exact by construction rather than by tolerance.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::uscwm {

/* ======================= P3: git change coupling ======================= */

// Upper-tail P(X >= k) for X ~ Binomial(n, p).
//   n <= 100: exact log-space pmf sum.
//   n >  100: continuity-corrected normal tail (erfc), per the plan.
double binomial_upper_tail_p(uint32_t k, uint32_t n, double p) noexcept;

struct NumstatFile {
    std::string path;
    uint64_t    added{0};
    uint64_t    deleted{0};
    bool        binary{false};
};

struct GitCommit {
    std::string              commit; // hex object id from the "commit " header
    bool                     merge{false};
    std::vector<NumstatFile> files;
};

// Incremental parser for `git log --numstat --name-only` (and `-m` merge
// output). Chunks may split lines arbitrarily; finish() flushes the tail.
class GitLogParser {
public:
    explicit GitLogParser(uint32_t merge_cap = 100) noexcept;

    void                   feed(std::string_view chunk);
    void                   finish();
    std::vector<GitCommit> take_commits();

    bool     has_pending_commit() const noexcept { return in_commit_; }
    uint32_t merge_capped_commits() const noexcept { return merge_capped_; }

private:
    void consume_line(std::string_view line);
    void flush_commit();

    uint32_t               merge_cap_;
    uint32_t               merge_capped_{0};
    std::string            partial_;
    GitCommit              pending_{};
    bool                   in_commit_{false};
    bool                   in_message_{false};
    std::vector<GitCommit> ready_;
};

struct SparseCsr {
    std::vector<uint32_t> row_ptr; // rows + 1 entries
    std::vector<uint32_t> col_idx;
    std::vector<double>   values;

    uint32_t rows() const noexcept {
        return row_ptr.empty() ? 0u : static_cast<uint32_t>(row_ptr.size() - 1);
    }
};

struct CouplingEdge {
    uint32_t file_a{0};
    uint32_t file_b{0};
    uint32_t co_changes{0};
    uint32_t changes_a{0};
    uint32_t changes_b{0};
    double   coupling{0.0};
    double   p_value{1.0};
};

struct CouplingGraph {
    std::vector<std::string> paths;        // interned file ids
    std::vector<uint32_t>    change_count; // commits touching each file
    SparseCsr                coupling;     // symmetric, zero diagonal
    std::vector<uint32_t>    co_changes;   // parallel to coupling.col_idx
    std::vector<double>      p_value;      // parallel to coupling.col_idx
    uint32_t                 commits{0};
    uint32_t                 merge_capped{0};

    // Canonical a < b edge list (each undirected edge once).
    std::vector<CouplingEdge> edges() const;
};

// `merge_cap` is applied again here for callers that built GitCommit records
// themselves (a merge commit with more files is capped identically).
CouplingGraph build_change_coupling(const std::vector<GitCommit>& commits,
                                    uint32_t                     merge_cap = 100);

struct DirectoryCoupling {
    std::string dir_a;
    std::string dir_b;
    uint32_t    co_changes{0};
    uint32_t    changes_a{0};
    uint32_t    changes_b{0};
    double      coupling{0.0};
    double      p_value{1.0};
};

// Aggregates file-level co-change into directory pairs. Same-directory pairs
// are dropped unless include_same_directory is set. Output is sorted by
// (coupling desc, co_changes desc, dir_a, dir_b).
std::vector<DirectoryCoupling> aggregate_directory_coupling(const CouplingGraph& graph,
                                                            bool include_same_directory = false);

struct HotspotMetric {
    std::string path;
    double      churn{0.0};
    double      cognitive_cc{0.0};
};

struct HotspotScore {
    std::string path;
    double      churn_norm{0.0};
    double      cc_norm{0.0};
    double      score{0.0};
};

// Min-max normalizes both columns to [0, 1] and multiplies them. When a column
// is constant its normalized value is 0 (no discrimination, not a fake 1.0).
// Output is sorted by (score desc, path).
std::vector<HotspotScore> rank_hotspots(std::span<const HotspotMetric> metrics);

/* ========================= P4: clone engine ============================ */

enum class NodeRole : uint8_t { Structural = 0, Identifier = 1, Literal = 2 };

struct AstNode {
    uint32_t              kind{0};
    uint32_t              label{0}; // interned symbol/literal id, 0 = none
    NodeRole              role{NodeRole::Structural};
    std::vector<uint32_t> children;
};

// Node 0 is the root. The tree must be acyclic and every child index < nodes.
struct Ast {
    std::vector<AstNode> nodes;
};

enum class CloneType : uint8_t { None = 0, Type1 = 1, Type2 = 2, Type3 = 3, Type4 = 4 };

struct MerkleHashes {
    std::vector<uint64_t> t1;
    std::vector<uint64_t> t2;
    std::vector<uint64_t> t3;
    std::vector<uint32_t> subtree_size;
    std::vector<uint32_t> tin;  // DFS entry order
    std::vector<uint32_t> tout; // DFS exit order
};

MerkleHashes compute_merkle_hashes(const Ast& ast);

bool is_ancestor(const MerkleHashes& hashes, uint32_t ancestor, uint32_t node) noexcept;

// Fixed 64-hash MinHash over a token multiset. AVX2 updates eight hash lanes at
// a time with _mm256_min_epu32; the scalar oracle is bit-exact.
void   minhash64_scalar(const uint32_t* tokens, size_t n, uint32_t out[64]) noexcept;
void   minhash64_avx2(const uint32_t* tokens, size_t n, uint32_t out[64]) noexcept;
double minhash_jaccard(const uint32_t sig_a[64], const uint32_t sig_b[64]) noexcept;

// SA-IS suffix array over an arbitrary uint32 alphabet, then Kasai O(n) LCP.
std::vector<uint32_t> sais_suffix_array(const std::vector<uint32_t>& s);
std::vector<uint32_t> kasai_lcp(const std::vector<uint32_t>& s,
                               const std::vector<uint32_t>& sa);

// Longest common substring length of two token sequences.
uint32_t longest_common_substring(const std::vector<uint32_t>& a,
                                  const std::vector<uint32_t>& b);

struct TedWeights {
    double delete_node{1.0};
    double insert_node{1.0};
    double relabel_same_role{0.25};
    double relabel_diff_role{1.5};
    double relabel_diff_kind{3.0};
};

// Weighted ordered-tree edit distance (Zhang-Shasha) between two subtrees.
double zhang_shasha_ted(const Ast& a, uint32_t root_a, const Ast& b, uint32_t root_b,
                        const TedWeights& weights = {});

// 1 - ted / max(size_a, size_b), clamped to [0, 1].
double tree_similarity(double ted, uint32_t size_a, uint32_t size_b) noexcept;

struct MinHashConfig {
    uint32_t bands{32};
    uint32_t rows{2};
    uint32_t band_hits{2};
};

struct CloneConfig {
    uint32_t      min_nodes{8};     // ignore subtrees smaller than this
    double        ted_similarity{0.75};
    uint32_t      min_lcp_tokens{4};
    double        min_jaccard{0.5};
    MinHashConfig minhash{};
};

struct ClonePair {
    uint32_t  a{0}; // subtree root node id
    uint32_t  b{0};
    CloneType type{CloneType::None};
    double    jaccard{0.0};
    double    ted{0.0};
    uint32_t  lcp_tokens{0};
};

// Full three-stage pass over one AST. Pairs are canonical (a < b), unique and
// sorted by (a, b). T1-T3 pairs come from normalized-hash equality; T4 pairs
// must additionally pass the LSH band filter, the LCP token check and the
// weighted TED similarity threshold. Nested same-tree pairs (one root an
// ancestor of the other) are never reported.
std::vector<ClonePair> detect_clones(const Ast& ast, const CloneConfig& config = {});

// Classifies one specific pair. `detail` (optional) receives the MinHash
// Jaccard estimate, TED distance and LCP token length.
CloneType classify_pair(const Ast& ast, const MerkleHashes& hashes, uint32_t a, uint32_t b,
                        const CloneConfig& config, ClonePair* detail = nullptr);

// Structural token sequence of a subtree in post-order (used by MinHash/LCP).
std::vector<uint32_t> subtree_tokens(const Ast& ast, uint32_t root);

// 32x2 LSH band filter over `count` flat 64-hash signatures
// (`signatures[i * 64 + h]`). Returns candidate pairs with at least
// config.band_hits shared bands, sorted by (a, b).
struct LshCandidate {
    uint32_t a{0};
    uint32_t b{0};
    uint32_t band_hits{0};
    double   jaccard{0.0};
};

std::vector<LshCandidate> lsh_candidates(std::span<const uint32_t> signatures,
                                        uint32_t                   count,
                                        const MinHashConfig&       config = {});

} // namespace cyber::uscwm
