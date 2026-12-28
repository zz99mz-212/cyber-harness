#pragma once

// Sheaf-aware EFE forager (lane B293, standalone).
//
// Invented extension from B281 §7 (see
// plans/recon/R45-wave3-frontier-research-and-codebase-reality-audit.md): plain EFE / coverage greedy cannot see that two chunks covering
// the SAME variable may assert opposite facts about it (stale copy vs the
// current source). This module adds a disagreement penalty to the greedy
// marginal gain:
//
//   G_sheaf(S) = G_EFE(S) - beta * sum_{pairs in S, shared v} JS(p_i(v)||p_j(v))
//                         - gamma * obstruction(S)
//
// with beta == gamma == 0 delegating to the plain selector code path
// exactly (the cut-wire / negative control). The sign convention follows
// fog_context.hpp:262-269: the B281 sketch's "+ beta*JS" is a penalty, so
// here beta/gamma are clamped to >= 0 and subtracted. Consequently a
// candidate whose beliefs *reconcile* a cycle (negative obstruction delta)
// gains, and one that opens a disagreeing cycle loses.
//
// The JS sum and the cycle obstruction are ENGINEERING STATISTICS, never
// exact cohomology. obstruction(S) is, per fundamental cycle of the
// overlap graph of S, |signed belief delta sum| around the cycle (each
// cycle named in the receipt). It is not dim H^1 of anything; see
// NODATA notes in the .cpp (single-variable cycles telescope to zero by
// construction, multi-edge simple graphs only, no 2-cells).
//
// Consumed interfaces (inspected, NOT linked -- this module is standalone
// so it can be built/tested while another lane owns fog_context.cpp):
//   - include/cyber/fog_context.hpp:74-96    ContextItem {id,tokens,info_gain,...}
//   - include/cyber/fog_context.hpp:98-108   Weights; :117-135 Selection
//   - include/cyber/fog_context.hpp:255-272  sheaf-EFE sketch in fog header
//                                            (G_sheaf, beta/gamma >= 0,
//                                             beta==gamma==0 == plain exactly)
//   - include/cyber/fog_context.hpp:294-301  ChunkBelief {variable,p} and
//                                            js_divergence_bernoulli (bits,[0,1])
//   - include/cyber/fog_context.hpp:308-334  SheafCycleObs / SheafEfeReport
//                                            (cycle name "a->b->c->a",
//                                             signed_sum, obstruction=|signed_sum|)
//   - include/cyber/fog_context.hpp:342-355  ForageSource (id, beliefs:351)
//   - include/cyber/fog_context.hpp:357-376  ForageWeights / ForageOptions
//                                            (mode, sheaf_beta, sheaf_gamma:373-375)
//   - include/cyber/cellular_sheaf.hpp:5-14  d0 coboundary orientation
//                                            (rho_dst(x_dst)-rho_src(x_src))
//   - include/cyber/cellular_sheaf.hpp:53-66 SheafCohomologyReport (exact ranks;
//                                            NOT computed here -- proxy only)
//   - include/cyber/cellular_sheaf.hpp:199-204 BrokenCycle (named-cycle idea);
//     :206-223 WorkspaceSheafReport
// Local types below mirror the fog shapes under distinct names in
// namespace cyber::sheaf_efe so both headers can coexist; an integration
// lane adapts ForageSource -> SheafChunk (id, tokens, beliefs, coverage).

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace cyber::sheaf_efe {

// One chunk's local posterior over a shared (overlap) variable: p is the
// mass on the distinguished canonical value, 1-p on the alternative
// (mirrors fog_context.hpp:294-297 ChunkBelief). p is clamped to [0,1];
// non-finite p and empty variable names are ignored; duplicate variables:
// last entry wins.
struct LocalBelief {
    std::string variable;
    double      p = 0.5;
};

// ForageSource-like candidate (fog_context.hpp:342-355), reduced to what
// selection needs. epistemic/pragmatic are the modelled EFE terms of the
// chunk (B281 §7(1)): expected uncertainty/Bayes-risk reduction and
// extrinsic preference value, both in the same arbitrary modelled units.
// covered_variables drive novelty diminishing returns; beliefs drive the
// sheaf penalties. Non-finite epistemic/pragmatic are treated as 0.
struct SheafChunk {
    std::string              id;
    uint64_t                 tokens             = 0;
    double                   epistemic          = 0.0;
    double                   pragmatic          = 0.0;
    std::vector<std::string> covered_variables;
    std::vector<LocalBelief> beliefs;
    bool                     available          = true;
    std::string              nodata_reason; // used when available == false
};

struct SheafEfeOptions {
    uint64_t token_budget = 0; // hard cap; 0 -> NODATA:zero-budget
    double   beta         = 0.0; // JS penalty weight, clamped to >= 0
    double   gamma        = 0.0; // obstruction penalty weight, clamped >= 0
    double   token_price  = 0.0; // modelled cost per token (lambda)
    // Per-variable novelty weights; absent variables weigh 1.0.
    std::map<std::string, double> variable_weights;
    // Priced stop: stop when the best marginal gain is <= 0 (B281 §3.5/§7).
    // When false, selection continues while budget/candidates remain.
    bool priced_stop = true;
};

// One fundamental cycle of the overlap graph of a set, named by chunk ids
// in traversal order rotated to start at the smallest id (mirrors
// fog_context.hpp:313-318 SheafCycleObs). Diagnostic statistic only.
struct CycleObs {
    std::vector<std::string> nodes; // traversal order, no repeated tail
    std::string              name;  // "a->b->c->a"
    double                   signed_sum  = 0.0;
    double                   obstruction = 0.0; // |signed_sum|
};

// Diagnostics for a set (mirrors fog_context.hpp:323-334 SheafEfeReport).
// beta/gamma are the EFFECTIVE clamped weights.
struct SheafEfeReport {
    bool        active            = false; // beta>0 || gamma>0
    double      beta              = 0.0;
    double      gamma             = 0.0;
    double      raw_js            = 0.0; // sum of pairwise JS over shared vars
    double      raw_obstruction   = 0.0; // sum of |signed_sum| over cycles
    double      penalty           = 0.0; // beta*raw_js + gamma*raw_obstruction
    std::size_t overlap_pairs     = 0;   // pairs sharing >= 1 belief variable
    std::size_t overlap_variables = 0;   // (pair, variable) incidences summed
    std::vector<CycleObs> cycles;
    std::string nodata; // "NODATA:sheaf-no-beliefs" if penalties requested
                        // but no chunk carries any usable belief
};

struct SelectionStep {
    std::string id;
    double  gross_plain        = 0.0; // (epistemic+pragmatic) * novelty factor
    double  token_cost         = 0.0; // token_price * tokens
    double  js_delta           = 0.0; // JS(S+{c}) - JS(S)
    double  obstruction_delta  = 0.0; // Obs(S+{c}) - Obs(S) (may be negative)
    double  marginal           = 0.0; // effective marginal under this selector
    uint64_t tokens_after      = 0;
};

struct SheafEfeResult {
    std::vector<std::string>  ids;    // selected chunk ids, selection order
    std::vector<SelectionStep> steps; // parallel to ids
    double   plain_value = 0.0; // sum(gross_plain - token_cost) over steps
    double   sheaf_value = 0.0; // plain_value - beta*raw_js - gamma*raw_obstruction
                                // (= sum of sheaf marginals; == plain if beta=gamma=0)
    uint64_t tokens_used = 0;
    bool     stopped_priced = false; // stopped because best marginal <= 0
    SheafEfeReport report;
    std::string nodata; // empty on success, else "NODATA:<reason>"

    bool ok() const noexcept { return nodata.empty(); }
    // Deterministic receipt text: equal selections (any input order, unique
    // ids) serialise to equal bytes. Fixed 17-significant-digit doubles.
    std::string serialize() const;
};

// Jensen-Shannon divergence in bits, in [0,1]. Symmetric; JS(p,p)==0,
// JS(0,1)==1. p,q clamped to [0,1]; non-finite inputs treated as 0.5.
double js_divergence_bernoulli(double p, double q) noexcept;

// JS divergence (bits) between two categorical distributions over the same
// outcomes. Entries are clamped to >= 0 and renormalised; size mismatch
// pads the shorter with zeros; empty/either-all-zero -> 0. Utility for
// adapters carrying richer local posteriors than a Bernoulli p.
double js_divergence_categorical(std::span<const double> a,
                                 std::span<const double> b) noexcept;

// Penalty diagnostics for an explicit set (order-independent: nodes are
// sorted by id internally). beta/gamma clamped to >= 0 there too.
SheafEfeReport evaluate_set(std::span<const SheafChunk> selected,
                            double beta, double gamma);

// Plain-EFE greedy baseline. Marginal of c given S:
//   gross = (epistemic+pragmatic) * novelty(c|S) - token_price*tokens(c)
// where novelty is the (weighted) fraction of c's covered variables not
// yet covered by S (1.0 when c declares no covered variables).
SheafEfeResult select_plain(std::span<const SheafChunk> candidates,
                            const SheafEfeOptions& options = {});

// Sheaf-aware greedy: marginal -= beta*JS_delta + gamma*obstruction_delta.
// beta == gamma == 0 delegates to select_plain exactly (same code path,
// same steps, same serialize() bytes) -- the negative control.
SheafEfeResult select_sheaf(std::span<const SheafChunk> candidates,
                            const SheafEfeOptions& options = {});

} // namespace cyber::sheaf_efe
