#pragma once

// USCWM P1/P2 (Plan 31 §4.3, Appendix J.1, REQ-31-19).
//
// P1 · Zero-regex FlatUast
//   * SoA AST columns: kind/parent/depth/span_start/span_end/token_hash.
//   * Single-pass structural byte pre-scanner: AVX2 8-way compare
//     (_mm256_cmpeq_epi8 + _mm256_movemask_epi8) with a scalar oracle.
//   * Scoped McCabe + depth-weighted cognitive complexity. Nesting is derived
//     from the span stack, so it strictly decrements on scope exit instead of
//     monotonically growing like the repo-awareness bug this fixes.
//
// P2 · CFG / DFG / SCC / HLFET
//   * Basic-block CFG with explicit BranchTrue/BranchFalse/Return edges.
//   * Intra-procedural reaching-definitions DFG, a bitset fixpoint whose
//     union/diff steps use 256-bit AVX2 (_mm256_or_si256 /
//     _mm256_andnot_si256) with a scalar parity oracle.
//   * Iterative Tarjan SCC (explicit frame stack, no recursion) and HLFET
//     critical-path build ordering with deterministic tie-break.
//
// Everything here is deterministic: no <regex>, no randomness, no hash-order
// dependence. Every AVX2 fast path is paired with a scalar oracle.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::uscwm {

/* ============================================================================
 * P1 · FlatUast SoA
 * ========================================================================== */

enum class UastKind : std::uint16_t {
    Root = 0,
    Func,
    If,
    Else,
    Loop,
    Switch,
    Catch,
    LogicalOp,
    Call,
    Return,
    Assign,
    Block,
    Decl,
};

const char* to_string(UastKind kind) noexcept;

// Parallel SoA columns. Every column has exactly the same length. `depth` is an
// advisory column: `derive_depths()` and `compute_scoped_complexity()` do not
// trust it, they re-derive nesting from the half-open spans so a monotonic
// counter can never leak into a metric.
struct FlatUast {
    std::vector<UastKind> kind;
    std::vector<std::uint32_t> parent;
    std::vector<std::uint8_t> depth;
    std::vector<std::uint32_t> span_start;
    std::vector<std::uint32_t> span_end;
    std::vector<std::uint64_t> token_hash;

    std::size_t size() const noexcept { return kind.size(); }
    bool empty() const noexcept { return kind.empty(); }
    void clear() noexcept;
    void reserve(std::size_t n);

    // Appends one node. `parent_idx` is clamped into range; depth is set to
    // parent depth + 1 (saturating at 255), except the root which is depth 0.
    std::uint32_t push_node(UastKind k, std::uint32_t parent_idx, std::uint32_t start,
                            std::uint32_t end, std::uint64_t hash);

    // Parallel-column lengths agree, parents precede children, spans are
    // non-decreasing in start and end >= start.
    bool validate() const noexcept;
};

// Recomputes `depth` from the span stack (strict pop on scope exit).
void derive_depths(FlatUast& ast) noexcept;

/* ============================================================================
 * P1 · Structural byte pre-scanner (8 delimiter classes)
 * ========================================================================== */

struct ByteClassCounts {
    std::uint64_t open_brace{0};
    std::uint64_t close_brace{0};
    std::uint64_t open_paren{0};
    std::uint64_t close_paren{0};
    std::uint64_t open_bracket{0};
    std::uint64_t close_bracket{0};
    std::uint64_t semicolon{0};
    std::uint64_t comma{0};

    std::uint64_t total() const noexcept;
    bool operator==(const ByteClassCounts&) const noexcept = default;
};

bool avx2_available() noexcept;

// Scalar reference oracle.
ByteClassCounts structural_scan_scalar(const std::uint8_t* data, std::size_t len) noexcept;
// 32-byte AVX2 chunks + scalar tail. Falls back to the oracle when AVX2 is not
// compiled in or not attested at runtime.
ByteClassCounts structural_scan_avx2(const std::uint8_t* data, std::size_t len) noexcept;
// Runtime dispatch: AVX2 when attested, scalar otherwise.
ByteClassCounts structural_scan(const std::uint8_t* data, std::size_t len) noexcept;

// Minimal zero-regex structural builder: keyword/delimiter driven FlatUast
// with brace-scoped parents and strict depth decrement on '}'.
FlatUast build_flat_uast(const std::uint8_t* data, std::size_t len);

/* ============================================================================
 * P1 · Scoped complexity
 * ========================================================================== */

struct ComplexityMetrics {
    std::uint32_t mccabe_cc{1};
    std::uint32_t cognitive_cc{0};
    std::uint32_t max_nesting{0};
    std::uint32_t return_count{0};
};

// Nesting comes from the half-open span stack, never from `ast.depth`.
ComplexityMetrics compute_scoped_complexity(const FlatUast& ast) noexcept;

/* ============================================================================
 * P2 · CFG
 * ========================================================================== */

enum class StmtKind : std::uint8_t { Assign = 0, Call, If, Loop, Return };
const char* to_string(StmtKind kind) noexcept;

// Structured statement. `body` is the taken branch of If and the body of Loop;
// `else_body` is the not-taken branch of If. defs/uses are variable bitmasks.
struct Stmt {
    StmtKind kind{StmtKind::Assign};
    std::uint32_t defs{0};
    std::uint32_t uses{0};
    std::vector<Stmt> body;
    std::vector<Stmt> else_body;
};

// Flattened statement (index == statement id inside a Cfg).
struct FlatStmt {
    StmtKind kind{StmtKind::Assign};
    std::uint32_t defs{0};
    std::uint32_t uses{0};
};

enum class FlowEdgeKind : std::uint8_t {
    Fallthrough = 0,
    BranchTrue,
    BranchFalse,
    Return,
    Output,
    DataDep,
};
const char* to_string(FlowEdgeKind kind) noexcept;

struct CfgEdge {
    std::uint32_t from{0};
    std::uint32_t to{0};
    FlowEdgeKind kind{FlowEdgeKind::Fallthrough};
    bool operator==(const CfgEdge&) const noexcept = default;
};

struct CfgBlock {
    std::uint32_t id{0};
    std::uint32_t begin{0};  // first FlatStmt index
    std::uint32_t end{0};    // one past the last FlatStmt index
    std::vector<std::uint32_t> succ;
};

struct Cfg {
    std::vector<FlatStmt> stmts;
    std::vector<CfgBlock> blocks;
    std::vector<CfgEdge> edges;
    std::uint32_t entry{0};
    std::uint32_t exit{0};
    std::string nodata_reason;

    bool ok() const noexcept { return nodata_reason.empty(); }
};

Cfg build_cfg(const std::vector<Stmt>& program);

/* ============================================================================
 * P2 · Bitset primitives (AVX2 fast path + scalar parity oracle)
 * ========================================================================== */

struct BitSet {
    std::vector<std::uint64_t> words;

    explicit BitSet(std::size_t nbits = 0);

    std::size_t bit_size() const noexcept { return words.size() * 64; }
    bool test(std::size_t bit) const noexcept;
    void set(std::size_t bit);
    void reset() noexcept;
    bool none() const noexcept;
    std::size_t count() const noexcept;
    bool operator==(const BitSet&) const noexcept = default;
};

// dst |= src over min(words) 256-bit lanes, scalar tail.
void bitset_union_avx2(BitSet& dst, const BitSet& src) noexcept;
void bitset_union_scalar(BitSet& dst, const BitSet& src) noexcept;
// dst &= ~src over min(words) 256-bit lanes, scalar tail.
void bitset_diff_avx2(BitSet& dst, const BitSet& src) noexcept;
void bitset_diff_scalar(BitSet& dst, const BitSet& src) noexcept;

/* ============================================================================
 * P2 · Reaching definitions
 * ========================================================================== */

struct DataFlowEdge {
    std::uint32_t def_stmt{0};
    std::uint32_t use_stmt{0};
    std::uint32_t var{0};
    bool operator==(const DataFlowEdge&) const noexcept = default;
};

struct ReachingDefs {
    std::vector<BitSet> in;
    std::vector<BitSet> out;
    std::vector<DataFlowEdge> data_edges;
    std::uint32_t def_count{0};
    std::uint32_t iterations{0};
    bool converged{false};
    std::string nodata_reason;

    bool ok() const noexcept { return nodata_reason.empty() && converged; }
};

ReachingDefs compute_reaching_defs(const Cfg& cfg);

/* ============================================================================
 * P2 · SCC + HLFET build topology
 * ========================================================================== */

struct SccResult {
    std::vector<std::uint32_t> component;  // node -> component id
    std::uint32_t component_count{0};
    std::string nodata_reason;

    bool ok() const noexcept { return nodata_reason.empty(); }
};

// Iterative Tarjan (explicit frame stack). Component ids are assigned in
// completion (pop) order; vertices and neighbours are visited in the given
// order, so the result is deterministic.
SccResult tarjan_scc(std::uint32_t node_count,
                     const std::vector<std::vector<std::uint32_t>>& adj);

struct BuildNode {
    std::uint32_t id{0};
    double est_ms{10.0};
    std::vector<std::uint32_t> deps;  // prerequisite node ids
};

struct BuildSchedule {
    std::vector<std::uint32_t> order;
    std::vector<double> blevel;  // bottom level, indexed by id
    std::string nodata_reason;

    bool ok() const noexcept { return nodata_reason.empty(); }
};

// HLFET: highest bottom-level first. Ties break on the smallest id, so the
// order is identical across runs and across input permutations.
BuildSchedule schedule_hlfet_build_order(const std::vector<BuildNode>& nodes);

}  // namespace cyber::uscwm
