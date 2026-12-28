#pragma once

/*
 * cyber::cognitive::EGraphArena - U03 (Plan 30 §6.3).
 *
 * An arena-allocated, CPU-native equality-saturation e-graph plus a Z3-backed
 * equivalence / structural-induction engine.
 *
 * Design rules:
 *   - the arena is a single fixed allocation (<= max_bytes, 16 MiB by
 *     default): every ENode, the union-find, the hash-cons table, the worklist
 *     and the extraction scratch live inside it. `add()` never calls malloc;
 *   - the union-find uses path halving + union by size (O(alpha(N)));
 *   - `rebuild()` is congruence closure: two e-nodes with equal operators and
 *     equal (canonical) children are merged until a fixpoint;
 *   - every positive verdict is PROVED_RESTRICTED: Z3 checked the SMT-LIB
 *     encoding that was handed to it, which is a *model* of the claim, not the
 *     C++ predicate itself;
 *   - a claim is only called equivalent after Z3 independently returns unsat
 *     for `(not (= lhs rhs))`; the certificate SHA-256 binds the exact script.
 *
 * Status vocabulary (SaturationReceipt::status):
 *   "PROVED_RESTRICTED"   both Z3 queries returned unsat
 *   "REFUTED:witness=N"   a Z3 model refuted the base or the inductive step
 *   "NODATA:egraph-budget"  saturation hit the iteration/node cap
 *   "NODATA:z3-<reason>"  Z3 returned unknown/error/unsupported encoding
 */

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace cyber::cognitive {

using EClassId = std::uint32_t;

inline constexpr EClassId kInvalidEClass = UINT32_MAX;

/* Operator vocabulary of the term language. Add/Mul/Fma have their arithmetic
 * meaning in the Z3 projection; every other operator is projected as an
 * uninterpreted function (congruence only, never an arithmetic identity). */
enum class EOp : std::uint16_t {
    Add = 0,
    Mul = 1,
    Fma = 2,
    BitXor = 3,
    Popcnt = 4,
    Diff = 5,
    Int = 6,
    Commutator = 7,
    Sym = 8,
    Const = 9,
};

const char* to_string(EOp op) noexcept;
/* 0 for an unknown name. */
EOp op_from_string(std::string_view name) noexcept;
/* Maximum arity of an operator (Const is 0, Fma is 3, the rest 1 or 2). */
std::uint16_t op_arity(EOp op) noexcept;

struct ENode {
    std::uint16_t op_tag{0}; /* static_cast<uint16_t>(EOp) */
    std::uint16_t arity{0};
    std::uint32_t child[4]{0, 0, 0, 0}; /* canonical EClassIds */
    std::int64_t imm_num{0};            /* exact rational numerator for Const */
    std::int64_t imm_den{1};            /* exact rational denominator for Const */

    EOp op() const noexcept { return static_cast<EOp>(op_tag); }
};

bool operator==(const ENode& a, const ENode& b) noexcept;
bool operator!=(const ENode& a, const ENode& b) noexcept;

struct RewriteRule {
    std::string name;
    std::string lhs_pattern;
    std::string rhs_pattern;
    bool requires_z3_guard{false};
};

struct SaturationReceipt {
    bool equivalent{false};
    bool saturated{false};
    std::uint32_t eclasses{0};
    std::uint32_t enodes{0};
    std::uint32_t iterations{0};
    std::string extracted_best_expr;
    std::string z3_certificate_sha256; /* non-empty iff Z3 independently verified */
    std::string status;               /* see the vocabulary in the file header */
};

class EGraphArena {
public:
    /* Throws std::invalid_argument when the fixed layout for max_nodes does not
     * fit in max_bytes (the arena is never grown past its budget). */
    explicit EGraphArena(std::size_t max_nodes = 65536,
                         std::size_t max_bytes = 16u * 1024u * 1024u);
    ~EGraphArena();
    EGraphArena(const EGraphArena&) = delete;
    EGraphArena& operator=(const EGraphArena&) = delete;
    EGraphArena(EGraphArena&&) = delete;
    EGraphArena& operator=(EGraphArena&&) = delete;

    /* Bytes reserved by the fixed arena and bytes actually consumed (nodes). */
    std::size_t arena_bytes() const noexcept { return capacity_bytes_; }
    std::size_t arena_used_bytes() const noexcept;
    std::size_t max_nodes() const noexcept { return max_nodes_; }

    std::uint32_t enode_count() const noexcept { return node_count_; }
    std::uint32_t eclass_count() const noexcept { return class_count_; }

    /* Canonicalises, hash-conses, and returns the class id. kInvalidEClass when
     * the node cap is reached (a typed budget refusal, never silent growth). */
    EClassId add(const ENode& n);
    /* Convenience builders. */
    EClassId add_const(std::int64_t num, std::int64_t den = 1);
    EClassId add_op(EOp op, std::span<const EClassId> children);

    EClassId find(EClassId id) const noexcept;
    bool equivalent(EClassId a, EClassId b) const noexcept { return find(a) == find(b); }

    EClassId merge(EClassId a, EClassId b);
    void rebuild(); /* congruence closure to a fixpoint */

    /* Bounded equality saturation over `rules`, then a Z3 equivalence check of
     * the two classes. Never claims equivalence from saturation alone: the
     * certificate is only issued when Z3 returns unsat. */
    SaturationReceipt saturate_and_prove(EClassId lhs, EClassId rhs,
                                         std::span<const RewriteRule> rules,
                                         std::uint32_t max_iters = 32);

    /* Genuine structural induction over the natural numbers:
     *   base:  P(0)                     must be unsat when negated
     *   step:  forall k >= 0. P(k) => P(k+1)   must be unsat when negated
     * `predicate_smt2` must define `(define-fun P ((n Int)) Bool ...)`.
     * Both obligations are discharged by Z3, so P holds for every n >= 0 in
     * the SMT model. Restricted: the encoding is the caller's. */
    SaturationReceipt prove_structural_induction(std::string_view predicate_smt2);

    /* Z3 equivalence of two complete SMT-LIB scripts: the first must define a
     * Real term `(define-fun LHS () Real ...)`, the second
     * `(define-fun RHS () Real ...)`; the check asserts `(not (= LHS RHS))`.
     * Used by the induction engine and exposed for W6. */
    static SaturationReceipt prove_equivalence_smt2(std::string_view lhs_smt2,
                                                   std::string_view rhs_smt2);

    /* Smallest-cost extracted expression of a class ("" when the class has no
     * finite-cost representative, e.g. a cycle). */
    std::string extract(EClassId id);

    /* Opaque fixed-arena state (defined in egraph.cpp). Public only so the
     * file-local algorithms can name it; it exposes no API. */
    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
    std::size_t capacity_bytes_ = 0;
    std::size_t max_nodes_ = 0;

    std::uint32_t node_count_ = 0;
    std::uint32_t class_count_ = 0;
};

} // namespace cyber::cognitive
