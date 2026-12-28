#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::arch {
class MacroArchGraph; // MAG, included only by the implementation
} // namespace cyber::arch

namespace cyber::context {

/* ============================================================================
 * Fog Context Engine (FCE)
 *
 * The attention / context-selection policy of the Conductor (Plan R20 §3.1).
 * "Brain fog" is too much context with unclear relevance; FCE resolves it by
 * choosing a bounded, high-value working set under a hard token budget.
 *
 * v2 upgrades, all deterministic and receipt-measured in
 * tests/test_fog_context.cpp:
 *   1. a documented UTF-8/byte-class token estimator (estimate_tokens),
 *   2. pinned invariants that are never evicted,
 *   3. MMR redundancy + recency decay + MAG-anchor reachability +
 *      per-source diversity + a total deterministic tie-break,
 *   4. over-budget compression to a one-line digest with provenance,
 *   5. exact token accounting (kept + summarized == used <= budget).
 *
 * Every metric here is MODEL/TARGET until a receipt exercises it: this header
 * makes no claim about measured context quality.
 * ========================================================================== */

/* ----------------------------------------------------------------------------
 * Token estimator
 *
 * estimate_tokens() is a deterministic, allocation-free fixed-point model
 * (1/16-token units, rounded up once at the end):
 *
 *   ASCII byte classes            units
 *     space                          4   (4 spaces per token; indentation merges)
 *     tab                            6
 *     newline / control              8   (2 per token)
 *     letter [A-Za-z]                4   (4 letters per token)
 *     digit [0-9]                    5
 *     underscore                     6
 *     other punctuation             16   (one token each)
 *
 *   UTF-8 codepoints (decoded; invalid bytes cost 8 units each)
 *     2-byte (Latin-1, Greek, Cyrillic, Arabic, Hebrew, ...)   8
 *     3-byte CJK / Hangul / compatibility ideographs          14
 *     other 3-byte                                            10
 *     4-byte (emoji, supplementary planes)                    24
 *     combining mark U+0300..U+036F                            4
 *
 * It is exact for ASCII/whitespace in the sense of pure integer arithmetic
 * (no floats, no locale, no allocation) and it distinguishes UTF-8 codepoint
 * classes instead of counting bytes. It is NOT a vendor BPE tokenizer: the
 * error bound is measured against reference_token_count() on the repo corpus
 * and reported by the test binary. Never treat it as a model tokenizer.
 * -------------------------------------------------------------------------- */
uint64_t estimate_tokens(std::string_view text) noexcept;

/* Documented reference count used ONLY to measure estimate_tokens(). It is a
 * GPT-style pre-tokenisation plus a subword-merge proxy, not a vendor
 * tokenizer: a letter or whitespace run of B bytes costs max(1, ceil(B/4)), a
 * digit run max(1, ceil(B/3)), and a punctuation/other run of C codepoints
 * max(1, ceil(C/2)) (common operators such as "::" or "->" merge). Exposed so
 * the measurement is reproducible and auditable; it carries no model claim. */
uint64_t reference_token_count(std::string_view text) noexcept;

struct ContextItem {
    std::string              id;
    uint64_t                 tokens       = 0;    // caller-supplied or estimate_tokens(content)
    double                   ppr          = 0.0; // personalised PageRank relevance to the goal
    double                   uncertainty  = 0.0; // epistemic value of resolving this item
    double                   info_gain    = 0.0; // expected information gain
    double                   risk         = 0.0; // cost of being wrong / poisoning exposure
    uint64_t                 last_seen_ns = 0;   // evidence timestamp for recency decay
    std::vector<std::string> tags;                // topic labels used for redundancy

    /* Provenance (optional). source groups items ("src/control/fog_context.cpp",
     * "plan:12", "operator"); anchor is a MAG node id used for reachability;
     * digest is a caller-supplied one-line summary (synthesised when empty). */
    std::string source;
    std::string anchor;
    std::string digest;

    /* Pinned invariants: active task ids, open approvals, unsealed work,
     * operator constraints, the current goal/plan digest. Pinned items are
     * NEVER evicted or summarised. pinned_reason is free-form provenance. */
    bool        pinned        = false;
    std::string pinned_reason;
};

struct Weights {
    double info_gain   = 1.0;
    double ppr         = 1.0;
    double uncertainty = 0.5;
    double tokens      = 1.0;
    double risk        = 2.0;
    double redundancy  = 0.5;
    double recency     = 0.25; // coefficient of the recency factor [0,1]
    double anchor      = 0.5;  // coefficient of the MAG reachability weight [0,1]
    double diversity   = 0.25; // coefficient of already-selected items from the same source
};

struct Summary {
    std::string id;
    std::string digest; // one line, carries the provenance anchor
    std::string anchor; // provenance anchor actually emitted
    uint64_t    tokens = 0;
};

struct Selection {
    std::vector<std::string> ids;        // kept items, in greedy selection order
    std::vector<Summary>     summarized; // compressed items, in greedy order
    std::vector<std::string> dropped;    // items neither kept nor summarized

    uint64_t tokens_used       = 0; // tokens_kept + tokens_summarized
    uint64_t tokens_kept       = 0;
    uint64_t tokens_summarized = 0;

    uint32_t kept              = 0;
    uint32_t summarized_count  = 0;
    uint32_t dropped_count     = 0;
    uint32_t pinned_preserved  = 0;

    double      score       = 0.0; // sum of effective marginal scores of kept items
    bool        truncated   = false; // some item was summarized or dropped
    bool        over_budget = false; // only in the pinned-overflow NODATA case
    std::string nodata_reason;      // empty on success, else "NODATA:<reason>"
};

struct SelectionOptions {
    /* Recency decay: factor = 0.5^(age / half_life). Disabled when now_ns or
     * recency_half_life_ns is zero, so default behaviour is unchanged. */
    uint64_t now_ns               = 0;
    uint64_t recency_half_life_ns  = 0;

    /* Per-source diversity: a hard per-source token cap. 0 means
     * token_budget/2 for non-empty sources; a source can therefore never fill
     * the whole budget. Empty source is exempt (legacy callers). */
    uint64_t per_source_token_cap = 0;

    /* Optional MAG for KG-anchor reachability. When mag != nullptr and
     * goal_anchor is a node id, an item whose anchor is reachable within
     * max_anchor_hops gets weight 1/(1+hops); otherwise 0. Edges are followed
     * in both directions. A null graph reproduces the pre-MAG behaviour. */
    const cyber::arch::MacroArchGraph* mag = nullptr;
    std::string                        goal_anchor;
    uint32_t                           max_anchor_hops = 4;

    bool        summarize_over_budget = true;
    std::size_t summary_max_bytes     = 96;
};

/* Utility minus normalised token cost minus risk:
 *
 *   score = info_gain*w.info_gain + ppr*w.ppr + uncertainty*w.uncertainty
 *           - w.tokens * (tokens / token_budget) - w.risk * risk
 *
 * This is the base score only; selection adds recency, anchor, redundancy and
 * diversity terms. A zero budget normalises any non-zero token count to a cost
 * of 1.0 (a zero-token item costs nothing); it does not divide by zero. */
double item_score(const ContextItem& item, uint64_t token_budget,
                  const Weights& weights = {});

/* Hard budget selection.
 *
 * Pinned items are reserved first (ordered by score desc, then id) and are
 * never evicted or summarized. If the pinned set alone exceeds the budget the
 * selection returns ONLY the pinned items with over_budget = true and
 * nodata_reason = "NODATA:budget-too-small-for-pinned" -- never a silent drop.
 * That is the one documented exception to the hard cap; in every other case
 * tokens_used <= token_budget.
 *
 * The remaining budget is filled greedily by effective score:
 *   item_score + w.recency*recency + w.anchor*reachability
 *              - w.redundancy*max Jaccard(tags, selected)
 *              - w.diversity*(items already kept from the same source)
 * Ties break on id (lexicographically smallest first), so the result is
 * independent of input order whenever ids are unique.
 *
 * An item that does not fit the remaining budget (but is not larger than the
 * whole budget) is compressed to a one-line digest with a provenance anchor if
 * that digest fits; otherwise it is dropped. An item larger than the whole
 * budget is dropped (it can never fit). Accounting is exact:
 * tokens_kept + tokens_summarized == tokens_used <= token_budget.
 *
 * NODATA (returns no fabricated item):
 *   - empty items                      -> "NODATA:no-context-items"
 *   - zero budget, no pinned items     -> "NODATA:zero-budget"
 *   - pinned set larger than budget    -> "NODATA:budget-too-small-for-pinned"
 */
Selection select_working_set(std::vector<ContextItem> items, uint64_t token_budget,
                             const Weights& weights = {},
                             const SelectionOptions& options = {});

/* Decoherence analogue: age = now_ns > last_seen_ns ? now_ns - last_seen_ns : 0
 * (clock skew clamps to zero). Exact rule:
 *   - age > ttl_ns (including any age > 0 when ttl_ns == 0): the item is erased.
 *   - otherwise f = (ttl_ns == 0) ? 0.0 : age / ttl_ns, and
 *       uncertainty *= decay^f;  info_gain *= decay^f.
 * decay is clamped to [0, 1]; other fields are untouched. Items at exactly the
 * TTL are kept but fully decayed. */
void apply_ttl(std::vector<ContextItem>& items, uint64_t now_ns, uint64_t ttl_ns,
               double decay);

/* Stable, sorted, token-counted summary for the MetaLedger. Ids and records
 * are sorted lexicographically and doubles are fixed-precision, so equal
 * selections always serialise to identical bytes. */
std::string serialize_selection(const Selection& selection);

/* ============================================================================
 * Information-gain-driven context acquisition (the forager)
 *
 * The harness treats the model as an actuator: context must be CONSTRUCTED
 * before generation. Adapters (workspace index, KG, git, file reader, tool
 * output) enumerate candidate sources; the forager decides which of them are
 * worth their budget by expected uncertainty reduction, fetches ONLY the
 * selected ones, and emits a deterministic receipt.
 *
 * Objective (a monotone submodular set function over available sources):
 *
 *   f(S) = w.identifiers * |IDs(S)|
 *        + w.targets     * (H(T) - H(T \ T(S)))
 *        + w.novelty     * |tags(S)|
 *
 * where IDs(S) are distinct task identifiers covered by S, T is the universe
 * of candidate targets and H(r) = log2(r) is the entropy of a uniform choice
 * over r unresolved targets (H = 0 for r <= 1), and tags(S) is the distinct
 * tag set. Every term is coverage/entropy, so f is submodular and adding a
 * source never lowers it. Marginal value of c given S is f(S u {c}) - f(S).
 *
 * Cost of a source is its content units (tokens via estimate_tokens, or bytes)
 * plus the units of its provenance marker plus an optional latency penalty:
 *
 *   cost = units(content) + units("[[id=<id> kind=<kind>]]\n")
 *          + round(latency_weight * latency_us / 1000)
 *
 * Selection is exact for <= exact_max eligible sources (exhaustive over the
 * 2^n subsets of the objective above) and density-greedy otherwise. Only the
 * exact branch has the optimality property; the greedy branch is a documented
 * heuristic, not a 1-1/e claim under a knapsack constraint.
 *
 * Fetching happens ONLY for selected sources, through their adapter callback.
 * A selected source whose fetch fails stays in the receipt with a typed
 * NODATA status; it is never silently removed. The assembled context is
 * clamped to each source's charged content budget, so its token estimate can
 * never exceed the budget.
 *
 * Sheaf-aware EFE (mode flag, default off): plain coverage above cannot see
 * that two chunks covering the SAME identifier may assert opposite facts
 * about it (a stale copy vs the current source), nor that a third,
 * reconciling chunk agrees with one of them. With ForageMode::SheafEfe each
 * chunk additionally carries local posteriors over shared variables (see
 * ChunkBelief) and the objective becomes
 *
 *   G_sheaf(S) = G_EFE(S) - beta * sum_{pairs in S, shared v} JS(p_i(v)||p_j(v))
 *                         - gamma * obstruction(S)
 *
 * where obstruction(S) is an engineering proxy (NOT a cohomology dimension):
 * the sum over fundamental cycles of the overlap graph of |signed belief
 * delta sum| around the cycle, each cycle named in the receipt. beta/gamma
 * are penalty weights clamped to >= 0 (the B281 sketch's "+ beta*JS" term is
 * a penalty, i.e. its beta is negative; here the sign is explicit). With
 * beta == gamma == 0, or no beliefs supplied, selection runs the exact
 * legacy plain-EFE code paths and reproduces plain selection byte-for-byte
 * (the cut-wire / negative control in tests).
 *
 * Sinkhorn-batched allocation (mode flag, default off; B284 A1): facets are
 * the distinct effective targets (fallback: task identifiers), demand a_f = 1
 * per facet and supply b_j = 1 per eligible chunk. Cost
 *   C(f,j) = (chunk covers f ? 0 : sinkhorn_miss_cost)
 *          + sinkhorn_beta * (chunk cost / budget)
 * (beta is the token-cost weight: beta == 0 degenerates to pure
 * coverage-distance costs and budget is enforced only at extraction).
 * Unbalanced log-domain Sinkhorn-Knopp (frontier_sinkhorn_conformal.cpp
 * conventions: potentials f = rho*eps*(log a - LSE((g-C)/eps)),
 * rho = tau/(tau+eps), eps annealed down to sinkhorn_eps, bounded total
 * iterations) yields coupling P; finite tau < inf lets mass be REFUSED
 * (row/column sums shrink below marginals for irrelevant chunks/facets).
 * eps is clamped to >= 1e-4: eps -> 0 is the documented hard-assignment
 * degeneration (coupling concentrates on the min-cost chunk per facet,
 * entropic smoothing vanishes and exp() underflows); eps == 0 is never
 * divided by. Extraction is round-robin per facet by descending P mass
 * (ties: cheaper, then id), skipping chunks whose column mass is below
 * sinkhorn_min_mass and chunks that do not fit the remaining budget, so
 * quotas are constraints during selection, not post-hoc fixes.
 * Convergence is the marginal residual against the KL-shrunk marginals
 * (a_f*exp(-f_f/tau), b_j*exp(-g_j/tau)) <= sinkhorn_tol. A coupling that
 * does not converge within the iteration bound is NEVER used: selection
 * falls back to the submodular path and the receipt records
 * "NODATA:sinkhorn-nonconverged". The kernel is scalar std::exp (no
 * polynomial-exp); an AVX2 kernel is a follow-up: NODATA:avx2-sinkhorn-kernel.
 * PlainEfe (default) receipts are byte-identical to the pre-Sinkhorn
 * format: sinkhorn lines are emitted only in Sinkhorn mode.
 * ========================================================================== */

enum class ForageKind : uint8_t {
    WorkspaceSymbol = 0, // workspace-index symbol/ref hit
    KgNeighbour,         // knowledge-graph neighbour
    GitDiff,             // path touched by the recent git diff
    FileExcerpt,         // excerpt of a relevant file
    ToolOutput,          // output of a tool/command
    Count,
};

const char* forage_kind_name(ForageKind kind) noexcept;

/* One chunk's local posterior over a shared (overlap) variable, derived by
 * the adapter from the chunk's signature (e.g. the digest of the interface
 * fact it asserts about `variable`): p is the posterior mass on the
 * distinguished canonical value of the variable, 1-p on the alternative.
 * Bernoulli JS divergence between two chunks over a shared variable is the
 * disagreement statistic; it is an engineering penalty, never an exact
 * cohomology computation. p is clamped to [0,1]; non-finite and empty-
 * variable beliefs are ignored. Duplicate variables: last entry wins. */
struct ChunkBelief {
    std::string variable;
    double      p = 0.5;
};

/* Jensen-Shannon divergence (bits, in [0,1]) between Bernoulli(p) and
 * Bernoulli(q). Symmetric, deterministic; JS(x,x) == 0. */
double js_divergence_bernoulli(double p, double q) noexcept;

enum class ForageMode : uint8_t {
    PlainEfe = 0, // legacy submodular coverage objective only
    SheafEfe,     // coverage minus beta*JS disagreement minus gamma*obstruction
};

/* One fundamental cycle of the overlap graph of the selected set, named by
 * its chunk ids in traversal order (rotated to start at the smallest id).
 * signed_sum is the cyclic sum of signed belief deltas (per edge, summed
 * over that edge's shared variables, oriented along the traversal);
 * obstruction = |signed_sum|. Diagnostic statistic only. */
struct SheafCycleObs {
    std::vector<std::string> nodes;
    std::string name; // "a->b->c->a"
    double      signed_sum = 0.0;
    double      obstruction = 0.0; // |signed_sum|
};

/* Sheaf-EFE diagnostics for the selected set, carried in the receipt.
 * beta/gamma are the EFFECTIVE clamped weights (0 in plain mode), so a
 * plain run and a sheaf run with beta==gamma==0 serialize identically. */
struct SheafEfeReport {
    bool        active            = false; // penalty actually applied
    double      beta              = 0.0;
    double      gamma             = 0.0;
    double      raw_js            = 0.0; // sum of pairwise JS over shared vars
    double      raw_obstruction   = 0.0; // sum of |signed_sum| over cycles
    double      penalty           = 0.0; // beta*raw_js + gamma*raw_obstruction
    std::size_t overlap_pairs     = 0;   // selected pairs sharing >= 1 variable
    std::size_t overlap_variables = 0;   // (pair, variable) incidences summed
    std::vector<SheafCycleObs> cycles;
    std::string nodata; // "NODATA:sheaf-no-beliefs" when sheaf mode finds none
};

/* One candidate context source, already enumerated by an adapter. The forager
 * owns the decision; the adapter owns the data. identifiers/targets/tags are
 * the source's claims about what it covers; text is the payload (or empty when
 * the adapter fetches lazily). fetch, when set, is called ONLY if the source is
 * selected and may fill text/bytes. It returns false (and sets *err) on
 * failure; the failure is typed in the receipt. */
struct ForageSource {
    std::string id;
    ForageKind  kind = ForageKind::FileExcerpt;
    std::string text;
    uint64_t    bytes      = 0; // 0 -> text.size()
    uint64_t    latency_us = 0; // estimated fetch latency
    std::vector<std::string> identifiers; // task identifiers this source mentions
    std::vector<std::string> targets;     // candidate targets for the entropy term
    std::vector<std::string> tags;        // novelty labels
    std::vector<ChunkBelief> beliefs;     // local posteriors over shared vars (sheaf-EFE)
    bool        available = true;
    std::string nodata_reason; // typed absence when available == false
    std::function<bool(ForageSource&, std::string*)> fetch;
};

struct ForageWeights {
    double identifiers = 1.0;
    double targets     = 1.0;
    double novelty     = 0.25;
};

/* Selector mode. Submodular (exact/density-greedy on the objective above) is
 * the default and stays the fallback. Sinkhorn is the B284 alternative:
 * batched entropic allocation of facet demand over chunks (see
 * SinkhornForageOptions). Both fill the same hard budget. */
enum class ForageSelector : uint8_t { Submodular = 0, Sinkhorn, Count };

const char* forage_selector_name(ForageSelector selector) noexcept;

/* Log-domain unbalanced Sinkhorn allocation (B284), solved by the frontier
 * module (cyber::frontier::solve_unbalanced_sinkhorn: KL-unbalanced
 * entropic OT in the log domain, Estrin polynomial exp with an AVX2
 * log-sum-exp path and a scalar oracle). Rows are task facets (the sorted
 * union of task identifiers and candidate targets); columns are eligible
 * chunks. Cost[f][j] = distance(facet, chunk) + token_weight * cost_j/budget,
 * where distance is 0 when chunk j covers facet f (identifier or target)
 * and uncover_cost otherwise. Marginals: facet demand 1.0 per facet and a
 * soft per-chunk supply of 1.0 facet-unit, both KL-relaxed with scale tau,
 * so mass may be REFUSED for facets no chunk covers and for irrelevant
 * chunks instead of being forced (balanced OT cannot refuse). Epsilon is
 * annealed geometrically eps_start -> eps_end over anneal_stages solves;
 * the last stage's coupling is used. Selection takes, per facet, the
 * covering chunk with the largest coupling mass (ties: lower cost, then
 * id), subject to mass >= refusal_mass and the hard budget; quotas are the
 * facet demands, not a top-k ranking.
 *
 * Convergence is the frontier solver's potential-delta criterion at the
 * final epsilon within max_iters_per_stage. If it does not converge, the
 * allocation is NOT used: forage_context falls back typed to the submodular
 * selector and records "NODATA:sinkhorn-nonconverged" in the receipt.
 * As epsilon -> 0 the coupling concentrates on the minimum-cost pair per
 * facet, i.e. selection degenerates to per-facet greedy argmin cost
 * (documented negative control in tests; it is a limit statement, not a
 * claim that any finite epsilon is exactly greedy).
 *
 * Solver caps (frontier module): at most 64 facets and 32 eligible chunks;
 * beyond that the attempt is typed NODATA:sinkhorn-nonconverged and the
 * submodular selector runs. */
struct SinkhornForageOptions {
    double       eps_start           = 0.4;
    double       eps_end             = 0.1;
    uint32_t     anneal_stages       = 3;
    uint32_t     max_iters_per_stage = 200;
    double       tau                 = 1.0;  // KL relaxation; smaller refuses more
    double       tol                 = 1e-6; // potential-delta tolerance
    double       token_weight        = 1.0;
    double       uncover_cost        = 2.0;  // distance when a chunk misses a facet
    double       refusal_mass        = 0.10; // min coupling mass to select for a facet
    bool         use_avx2            = true;
};

/* Largest coupling mass found for one facet (best covering chunk), or the
 * largest mass anywhere on the row with an empty chunk_id when no eligible
 * chunk covers the facet (refusal evidence). Empty on the submodular path
 * and on a non-converged attempt that fell back. */
struct SinkhornFacetMass {
    std::string facet;
    std::string chunk_id;
    double      mass = 0.0;
};

struct SinkhornChunkMass {
    std::string id;
    double      mass = 0.0; // total coupling mass received by the chunk
};

struct ForageOptions {
    uint64_t    budget          = 0;     // hard cap in tokens or bytes
    bool        budget_in_bytes = false; // false -> estimate_tokens
    double      latency_weight  = 0.0;   // cost per millisecond of latency
    std::size_t exact_max       = 16;    // exact subset search up to this many
    std::size_t rejected_top    = 8;     // how many rejected entries to receipt
    std::string receipt_path;            // when non-empty, persist the receipt
    ForageSelector selector = ForageSelector::Submodular;
    SinkhornForageOptions sinkhorn{};
    /* Sheaf-aware EFE: mode flag plus JS/obstruction penalty weights
     * (clamped to >= 0). PlainEfe (default) and beta==gamma==0 reproduce
     * the legacy selection exactly. */
    ForageMode  mode        = ForageMode::PlainEfe;
    double      sheaf_beta  = 0.0;
    double      sheaf_gamma = 0.0;
};

struct ForageSelected {
    std::string id;
    ForageKind  kind  = ForageKind::FileExcerpt;
    double      value = 0.0; // marginal value at selection time (sheaf marginal when active)
    double      sheaf_penalty = 0.0; // marginal sheaf penalty added by this item (0 when inert)
    uint64_t    cost  = 0;   // fully loaded cost (content + marker + latency)
    uint64_t    tokens = 0;  // content units actually assembled
    std::string reason;     // why it was selected
    std::string status;     // "ok" or a typed NODATA
    std::string provenance; // the marker emitted into the context
};

struct ForageRejected {
    std::string id;
    double      value = 0.0; // marginal value against the final selection
    uint64_t    cost  = 0;
    std::string why;
};

struct ForageReceipt {
    std::string unit   = "tokens"; // "tokens" or "bytes"
    uint64_t    budget = 0;
    std::vector<ForageSelected> selected;
    std::vector<ForageRejected> rejected_top;
    double      total_value = 0.0;
    uint64_t    total_cost  = 0;
    uint32_t    fetched     = 0;
    uint32_t    failed      = 0;
    std::string nodata;                // empty on success, else "NODATA:<reason>"
    std::string persist_status;        // "not-requested" / "written:<path>" / typed NODATA
    /* Effective selector: "submodular", "sinkhorn", or
     * "sinkhorn-fallback-submodular" (non-convergence, see sinkhorn_nodata). */
    std::string selector        = "submodular";
    std::string sinkhorn_nodata;       // empty, or "NODATA:sinkhorn-nonconverged"
    bool        sinkhorn_converged = false;
    uint32_t    sinkhorn_iterations = 0; // total across annealing stages
    double      sinkhorn_epsilon = 0.0;  // final annealing epsilon used
    /* Max |row_sum - facet demand| over facets with >=1 covering eligible
     * chunk, from the final coupling. Unbalanced refusal targets are not
     * expected to reach demand, so uncovered facets are excluded here and
     * reported via sinkhorn_facet_mass instead. */
    double      sinkhorn_marginal_residual = 0.0;
    double      sinkhorn_potential_delta = 0.0;
    double      sinkhorn_primal_dual_gap = 0.0;
    std::vector<SinkhornFacetMass> sinkhorn_facet_mass;
    std::vector<SinkhornChunkMass> sinkhorn_chunk_mass; // sorted by chunk id
    SheafEfeReport sheaf;              // sheaf-EFE diagnostics for the selected set
    std::string sha256;                // sha256 of the receipt body (everything above)

    /* Deterministic text receipt. Equal receipts serialise to equal bytes;
     * sha256 is printed last and covers every line before it. */
    std::string serialize() const;
};

struct ForageResult {
    ForageReceipt           receipt;
    std::string             context; // provenance-marked assembled text
    std::vector<ContextItem> items;  // integration handle for select_working_set
    std::string             nodata;  // mirrors receipt.nodata
    bool ok() const noexcept { return nodata.empty(); }
};

/* Deterministic task identifier extraction: ASCII [A-Za-z_][A-Za-z0-9_]*
 * runs of length >= 3, plus their '_'-separated components of length >= 3,
 * minus a small English stop-word set. Sorted and unique. */
std::vector<std::string> task_identifiers(std::string_view task);

/* Forages context for `task` from `candidates` under `options.budget`.
 *
 * NODATA (never an empty success):
 *   - no candidate, or none available  -> "NODATA:forager-no-context-source"
 *   - budget == 0                     -> "NODATA:zero-budget"
 *   - nothing has positive marginal gain -> "NODATA:no-positive-gain"
 *   - every selected fetch failed     -> "NODATA:forager-fetch-failed"
 *
 * The receipt is persisted to options.receipt_path when it is non-empty; a
 * write failure is reported in persist_status, never hidden. */
ForageResult forage_context(std::string_view task,
                            std::vector<ForageSource> candidates,
                            const ForageOptions& options = {},
                            const ForageWeights& weights = {});

/* ============================================================================
 * BoR (bits-over-random) adaptive tool shortlisting (Plan 33 REQ-33-19)
 *
 * The tool menu is context too: a model that is offered 125 tools pays the
 * description budget for all of them and picks worse. BoR ranks the menu by
 * the expected information gain (bits) each tool adds over a random pick,
 * discounted by its prompt cost and by redundancy with tools already chosen.
 * The score is a deterministic heuristic, not a measured mutual information:
 * it is MODEL evidence until a receipt calibrates it against task success.
 *
 *   raw_i    = 1 + relevance_weight * |terms(summary_i, tags_i) ∩ task|
 *   penalty_i = overlap_penalty * |tags_i ∩ tags_selected|
 *   score_i  = raw_i - cost_weight * token_cost_i - penalty_i
 *
 * Greedy selection takes the highest score (ties: id) while
 * score >= min_score and |offered| < max_tools. Same input -> same menu and
 * same shortlist_sha256; no RNG, no clock. A full-catalog dump is impossible:
 * the cap is a hard menu bound. Unavailable tools are typed NODATA and are
 * never offered. An empty/whitespace task fails closed with
 * "NODATA:bor-empty-task"; a catalog whose entries all lack a unique id is
 * "NODATA:bor-catalog-malformed"; an empty catalog is "NODATA:bor-no-tools".
 * ========================================================================== */

struct ToolCandidate {
    std::string id;      // stable tool name
    std::string summary; // what the tool does (matched against the task)
    std::vector<std::string> tags;
    uint64_t    token_cost = 0; // prompt tokens needed to describe the tool
    bool        available   = true;
    std::string nodata_reason; // typed absence when available == false
};

struct BorShortlistOptions {
    std::size_t max_tools        = 24;   // hard menu cap
    double      relevance_weight = 1.0;  // bits per matched task term
    double      cost_weight      = 0.05; // bits discounted per prompt token
    double      overlap_penalty  = 0.5;  // bits removed per shared tag
    double      min_score        = 0.05; // below this a tool is not offered
};

struct BorToolChoice {
    std::string id;
    double      bor_score      = 0.0; // final marginal bits over random
    double      overlap_penalty = 0.0; // penalty against already-selected tools
    bool        selected       = false;
    std::string reason; // "selected" | "excluded:*" | typed NODATA
};

struct BorShortlist {
    std::vector<BorToolChoice> ranked;         // every candidate, deterministic
    std::vector<std::string>   tools_offered;  // selection order
    double                     bor_score = 0.0; // total bits of the menu
    double                     overlap_penalty_max = 0.0;
    std::string                shortlist_sha256; // over the canonical offered ids
    std::string                nodata;           // typed reason when empty
};

BorShortlist bor_shortlist_tools(std::string_view task,
                                 const std::vector<ToolCandidate>& candidates,
                                 const BorShortlistOptions& options = {});

/* ============================================================================
 * SYNAPSE spreading activation + winner-take-all lateral inhibition
 *
 * Pre-forager operating on a bi-temporal graph. Edges are filtered at
 * `at_time` (when > 0), optionally gated by ingestion time, attenuated by
 * exponential temporal decay, and damped for high-degree hubs. Lateral
 * inhibition suppresses candidates ranked below `wta_top_k`.
 * ========================================================================== */

struct BiTemporalEdge {
    std::string src;
    std::string dst;
    double      weight       = 1.0;
    uint64_t    t_valid_from = 0;
    uint64_t    t_valid_to   = 0; // 0 means open-ended (currently valid)
    uint64_t    t_ingested   = 0;
};

struct SynapseOptions {
    uint32_t max_hops               = 3;
    double   decay_per_hop          = 0.6;
    double   temporal_half_life_ns  = 0.0; // 0 disables exponential decay
    uint64_t at_time                = 0;   // 0 disables bi-temporal filtering
    bool     respect_ingestion_time = false;
    uint32_t wta_top_k              = 4;
    double   wta_inhibition         = 0.5; // [0, 1] strength against non-winners
    double   min_activation         = 1e-6;
    bool     suppress_hub_degree    = true;
    uint32_t hub_degree_threshold   = 8;
};

struct SynapseActivation {
    std::string node;
    double      activation     = 0.0; // post-WTA activation
    double      raw_activation = 0.0; // pre-WTA activation
    uint32_t    hops           = 0;
    bool        inhibited      = false;
};

struct SynapseReport {
    std::vector<SynapseActivation> ranked;
    uint32_t    edges_considered = 0;
    uint32_t    edges_expired    = 0;
    uint32_t    nodes_inhibited  = 0;
    std::string nodata;
};

struct ActiveChain {
    std::vector<std::string> nodes;
    uint32_t hops = 0;
    double score = 0.0;
};

struct ReachableSubgraph {
    std::vector<BiTemporalEdge> active_edges;
    std::vector<ActiveChain> chains;
    std::vector<std::string> expired_targets;
    uint32_t edges_expired = 0;
    uint32_t edges_decoy_pruned = 0;
};

class SynapseGraph {
public:
    void add_edge(BiTemporalEdge edge);
    size_t edge_count() const noexcept { return edges_.size(); }
    std::vector<std::string> nodes() const;
    uint32_t degree(std::string_view node, uint64_t at_time = 0) const;

    SynapseReport spread_activation(const std::vector<std::string>& seeds,
                                    const SynapseOptions& opts = {}) const;

    ReachableSubgraph extract_reachable_subgraph(const std::vector<std::string>& seeds,
                                                 const SynapseOptions& opts = {}) const;
    std::string render_compact_facts(const ReachableSubgraph& sub,
                                     uint64_t at_time) const;

private:
    std::vector<BiTemporalEdge> edges_;
};

/* ============================================================================
 * Wilsonian RG Kron-Schur spectral coarse-graining (K3)
 *
 * Partitions nodes into relevant (IR) and irrelevant (UV), forms the screened
 * symmetric positive-definite graph Laplacian H = L + kappa^2 I, integrates
 * out UV nodes via diagonally dominant conjugate-gradient (CG) solves of
 * H_UU x = H_UI[:, a], and emits the Schur-complement effective coupling
 * S_eff = H_II - H_IU H_UU^-1 H_UI. Exact chunk_id pointers and SHA-256
 * hashes are preserved verbatim.
 * ========================================================================== */

struct RgChunkNode {
    std::string chunk_id;
    std::string sha256;
    bool        relevant_ir = false;
    double      mass        = 1.0;
};

struct RgEdge {
    uint32_t u        = 0;
    uint32_t v        = 0;
    double   coupling = 1.0;
};

struct RgDigestEntry {
    std::string chunk_id;
    std::string sha256;
    double      effective_coupling = 0.0; // sum_{b != a} |S_eff(a, b)|
    double      self_coupling      = 0.0; // S_eff(a, a)
    double      screened_potential = 0.0; // ((L_II + kappa^2 I)^-1 m_I)_a
    bool        is_ir              = false;
};

struct RgCompactOptions {
    double   kappa              = 0.5;
    double   cg_tol             = 1e-8;
    uint32_t cg_max_iters       = 200;
    uint32_t max_digest_entries = 64;
};

struct RgCompactResult {
    std::vector<RgDigestEntry>       digest;
    std::vector<std::vector<double>> schur_complement; // |IR| x |IR|
    double      residual_norm = 0.0;
    uint32_t    cg_iters      = 0;
    bool        converged     = false;
    std::string sha256;
    std::string nodata;
};

RgCompactResult rg_compact_context(const std::vector<RgChunkNode>& nodes,
                                   const std::vector<RgEdge>& edges,
                                   const RgCompactOptions& opts = {});

/* ============================================================================
 * ByteRover 5-tier cheapest-exact memory router
 * ========================================================================== */

enum class MemoryTier : uint8_t {
    L0ExactCache      = 0,
    L1WorkingHot      = 1,
    L2EpisodicWarm    = 2,
    L3WorkspaceKgCold = 3,
    L4ExternalWeb     = 4,
};

const char* memory_tier_name(MemoryTier tier) noexcept;

struct MemoryTierQuery {
    bool     exact_cache_hit   = false;
    bool     in_working_hot    = false;
    bool     in_episodic_warm  = false;
    bool     in_workspace_kg   = false;
    bool     needs_freshness   = false;
    uint64_t age_ns            = 0;
    uint64_t freshness_ttl_ns  = 0;
    bool     external_allowed  = true;
    double   min_confidence    = 0.0;
    double   cached_confidence = 1.0;
};

struct MemoryTierRoute {
    MemoryTier  tier                = MemoryTier::L4ExternalWeb;
    uint32_t    estimated_cost_rank = 4;
    bool        exact               = false;
    std::string reason;
};

MemoryTierRoute route_memory_tier(const MemoryTierQuery& q) noexcept;

} // namespace cyber::context
