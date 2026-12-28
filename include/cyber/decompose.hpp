#pragma once

/*
 * Recursive decomposition with recomposition proof.
 *
 * The harness can be asked to break anything (a goal, a plan, a function, a
 * repo, a failure, a document) into atomic, verifiable units. This layer is
 * the generic engine:
 *
 *   - every unit carries a content-addressed, stable id (parent id + child
 *     index + content sha), so two equal decompositions are byte-identical;
 *   - a unit is a leaf only when it is atomic (declared or proven by the
 *     AtomicPredicate). A unit that is not atomic and cannot be decomposed is
 *     NEVER silently treated as atomic: it is typed
 *     NODATA:undecomposable:<id>;
 *   - a decomposed parent is accepted only when its recomposition check passes
 *     over the accepted leaves of its subtree; otherwise it is typed
 *     NODATA:recomposition-unproven:<id>;
 *   - limits are typed, never silent: NODATA:max-depth:<id>,
 *     NODATA:max-units and NODATA:max-branches:<id>:<dropped>.
 *
 * Dependency edges: for every non-root unit deps[0] is always its parent unit
 * id (the containment edge). deps[1] is the previous sibling when index > 0
 * (siblings are sequenced). Any dependencies the decomposer declared follow,
 * deduplicated in first-seen order. This invariant is what lets the Markdown
 * tree be reconstructed from the flat `all` list.
 *
 * Determinism: traversal is pre-order over the decomposer's child order, ids
 * are content-addressed, and the result sha256 is over a canonical
 * serialization of every unit and every NODATA entry.
 */

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {
class Tokenizer; /* token accounting (include/cyber/tokenizer.hpp) */
} // namespace cyber::control

namespace cyber::decomp {

/* ============================================================================
 * 1. Unit vocabulary
 * ========================================================================== */

enum class UnitKind { Goal, Plan, Function, Repo, Failure, Document, Count };

const char* to_string(UnitKind kind) noexcept;

struct Unit {
    std::string              id;
    std::string              kind;  /* UnitKind name ("Goal", "Plan", ...) */
    std::string              text;
    std::vector<std::string> deps;
    bool                     atomic = false;
    std::string              acceptance; /* what makes this unit verifiable */
};

/* Empty => this unit cannot be decomposed. */
using Decomposer = std::function<std::vector<Unit>(const Unit&)>;
/* True => the unit is atomic (a verifiable leaf). */
using AtomicPredicate = std::function<bool(const Unit&)>;
/* True => the leaves provably recompose to the parent. */
using RecompositionCheck = std::function<bool(const Unit& parent,
                                              const std::vector<Unit>& leaves)>;

struct DecomposeLimits {
    std::size_t max_depth = 6;             /* root is depth 0 */
    std::size_t max_units = 256;           /* includes the root */
    std::size_t max_parallel_branches = 32; /* children kept per parent */
};

struct DecompositionResult {
    bool                     ok = false; /* root accepted and no NODATA */
    std::vector<Unit>        leaves;     /* accepted atomic units, pre-order */
    std::vector<Unit>        all;        /* every visited unit, pre-order */
    std::vector<std::string> nodata;     /* typed absences, discovery order */
    std::string              sha256;    /* canonical digest of all + nodata */
};

/* Recursively decompose `root` until atomic or limited. The root keeps its
 * id when non-empty; an empty root id is content-addressed. Children always
 * get a fresh stable id. See the header comment for the acceptance rules. */
DecompositionResult decompose(const Unit& root,
                              Decomposer decomposer,
                              AtomicPredicate is_atomic,
                              RecompositionCheck recomposes,
                              const DecomposeLimits& limits = {});

/* Deterministic Markdown tree for the conductor: status, digest, the whole
 * unit tree (every visited unit, leaves marked), and every NODATA entry. */
std::string to_markdown(const DecompositionResult& result);

/* ============================================================================
 * 2. Token-bounded slicing (Plan 31 §5.4 recursive decomposition)
 * ============================================================================
 *
 * A target that does not fit one AST hole is cut into ordered,
 * non-overlapping slices whose union covers every byte exactly once. The byte
 * intervals are the authority: the cover is exact iff the first slice starts
 * at 0, every slice starts where the previous one ended, and the last slice
 * ends at target.size(). Concatenating target.substr(begin, end - begin) over
 * the slices therefore reproduces the target byte-for-byte.
 *
 * Cuts fall on tokenizer token boundaries, so a cut can never land inside a
 * multi-byte UTF-8 code point. Within that rule a cut backs off to a line
 * start whenever the line fits one hole; only a line longer than the hole cap
 * is split mid-line.
 *
 * k = ceil(total_tokens / hole_cap_tokens) is a MINIMUM: each slice holds at
 * most hole_cap_tokens tokens, and a cut earlier than the cap is only ever a
 * syntactic (line-start) cut. Boundary selection is a sequential scan and the
 * line-start index is merged from a FIXED 64-chunk layout, so the slices are
 * bit-identical for every worker count.
 */

struct Slice {
    std::size_t begin  = 0; /* byte offset into the target, inclusive */
    std::size_t end    = 0; /* byte offset into the target, exclusive */
    std::size_t tokens = 0; /* tokens of the target inside [begin, end) */
};

struct SliceLimits {
    std::size_t hole_cap_tokens = 0; /* 0 => refused, never an unbounded loop */
    std::size_t workers         = 1; /* parallelism for the line-start scan */
};

struct SliceResult {
    bool               ok = false;
    std::vector<Slice> slices;
    std::size_t        total_tokens = 0;
    std::size_t        workers      = 1; /* requested; slices are invariant to it */
    std::string        reason;          /* typed NODATA:<reason> when !ok */
};

/* Exact-cover token slicing. Typed refusals (never a silent result):
 *   - empty target            => NODATA:empty-target (0 slices)
 *   - hole_cap_tokens == 0    => NODATA:zero-hole-cap (0 slices)
 *   - tokenizer not lossless  => NODATA:tokenizer-not-lossless (0 slices)
 */
SliceResult slice_by_tokens(std::string_view target, const SliceLimits& limits,
                            const cyber::control::Tokenizer& tokenizer);

} // namespace cyber::decomp
