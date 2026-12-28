// Plan 31 · CW_31_34 · AdaptiveGranularityEngine monotonic-tightening tests.
//
// Non-degeneracy: the engine is a real function of the calibrated capability
// LCB, not a constant.  As capability falls the AST hole strictly shrinks,
// decomposition grows (never shallower), scaffolding / few-shot / TTC widen,
// verification gets more frequent, and no P6 invariant ever relaxes.  An
// uncalibrated profile carries the Beta(1,1) conservative prior - never a
// hardcoded 0.5 or 0.9 - and a frontier profile reaches WideHorizon.
#include "cyber/adaptive_granularity.hpp"

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

using cyber::iso::AdaptiveGranularityEngine;
using cyber::iso::BetaPosterior;
using cyber::iso::DispatchContract;
using cyber::iso::GrammarStrictness;
using cyber::iso::ModelIsoProfile;
using cyber::iso::ScaffoldTier;
using cyber::iso::ShrinkDecision;
using cyber::iso::ShrinkPolicy;
using cyber::iso::ShrinkRetryState;
using cyber::iso::ShrinkTrigger;
using cyber::iso::TaskComplexityVector;
using cyber::iso::monotonicity_violations;
using cyber::iso::parse_shrink_retry;
using cyber::iso::plan_shrink_retry;
using cyber::iso::survivor_is_equivalent_or_unobservable;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
  if (!ok) ++failures;
}

bool approx(double a, double b, double eps = 1e-12) {
  return std::fabs(a - b) <= eps;
}

BetaPosterior belief(double mean, double trials = 1000.0) {
  BetaPosterior b{};
  b.alpha = mean * trials;
  b.beta  = (1.0 - mean) * trials;
  return b;
}

// Builds a profile whose five capability axes all sit at `mean`, so the
// weighted lower credible bound tracks `mean` (strictly below it).
ModelIsoProfile make_profile(double mean, uint64_t window = 8192,
                             double reasoning_ratio = 0.0,
                             uint64_t cliff = 0,
                             uint32_t hole_cap = 0) {
  ModelIsoProfile p{};
  p.provider                      = "local";
  p.model                         = "unit-under-test";
  p.nominal_window_tokens         = window;
  p.effective_context_cliff       = cliff;
  p.calibrated_hole_cap_tok       = hole_cap;
  p.ast_patch_accuracy            = belief(mean);
  p.tool_ir_compliance            = belief(mean);
  p.first_try_compile             = belief(mean);
  p.non_hallucination             = belief(mean);
  p.diff_anchor_accuracy          = belief(mean);
  p.mean_reasoning_overhead_ratio = reasoning_ratio;
  return p;
}

TaskComplexityVector make_task(uint32_t body_tokens, bool multi_file = false) {
  TaskComplexityVector t{};
  t.target_body_tokens    = body_tokens;
  t.epistemic_uncertainty = 0.5;
  t.requires_multi_file   = multi_file;
  return t;
}

// Ascending capability ladder.  The interior stays above the documented
// min-hole floor (C_lcb^2 * 960 >= 1), so hole strictness is meaningful at
// every step.
const std::vector<double>& capability_ladder() {
  static const std::vector<double> ladder = {
      0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50,
      0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95};
  return ladder;
}

// T_hole is exactly the documented closed form, strictly increasing on the
// calibrated interior, non-decreasing in the ceiling and pinned to the
// documented bounds at the extremes.
void test_target_hole_spec() {
  const AdaptiveGranularityEngine engine{};
  const auto& lim = engine.limits();
  const uint32_t legacy = lim.legacy_max_hole_tokens;

  // Exact reference for the documented closed form, written independently.
  const auto expected = [&lim, legacy](double x, uint32_t ceiling) {
    const double lo  = static_cast<double>(lim.min_hole_tokens);
    const double hi  = std::max(lo, static_cast<double>(ceiling));
    const double leg = std::max(lo, static_cast<double>(legacy));
    double raw = lo + (leg - lo) * x * x;
    if (hi > leg) raw += (hi - leg) * x * x * x * x;
    raw = std::min(raw, hi);
    return static_cast<uint32_t>(
        std::clamp(std::floor(raw), lo, hi));
  };

  bool matches_spec = true;
  for (uint32_t ceiling : {64u, 100u, legacy, 4096u, 16384u, lim.max_hole_tokens}) {
    for (int i = 0; i <= 100; ++i) {
      const double x = static_cast<double>(i) / 100.0;
      matches_spec = matches_spec && engine.target_hole_tokens(x, ceiling) == expected(x, ceiling);
    }
  }
  check(matches_spec,
        "T_hole matches clamp(floor(min + (legacy-min)*C^2 + max(0,ceiling-legacy)*C^4), min, ceiling)");

  // Backward compatibility: at the legacy ceiling the old formula is exact.
  bool legacy_equivalent = true;
  for (int i = 0; i <= 100; ++i) {
    const double x = static_cast<double>(i) / 100.0;
    const double raw = static_cast<double>(lim.min_hole_tokens) +
                       static_cast<double>(legacy - lim.min_hole_tokens) * x * x;
    const auto old = static_cast<uint32_t>(std::clamp(
        std::floor(raw), static_cast<double>(lim.min_hole_tokens),
        static_cast<double>(legacy)));
    legacy_equivalent = legacy_equivalent && engine.target_hole_tokens(x, legacy) == old;
  }
  check(legacy_equivalent,
        "T_hole at the legacy ceiling is exactly the old clamp(64+960*C^2, 64, 1024)");

  check(engine.target_hole_tokens(0.0) == lim.min_hole_tokens,
        "T_hole(0) is the documented minimum");
  check(engine.target_hole_tokens(1.0) == lim.max_hole_tokens,
        "T_hole(1) is the documented maximum");
  check(engine.target_hole_tokens(-3.0) == lim.min_hole_tokens,
        "T_hole clamps a negative LCB to the minimum");
  check(engine.target_hole_tokens(3.0) == lim.max_hole_tokens,
        "T_hole clamps an out-of-range LCB to the maximum");

  // The ceiling is a real parameter: never exceeded, never lowers the hole.
  bool bounded = true;
  bool ceiling_monotone = true;
  for (int i = 0; i <= 10; ++i) {
    const double x = static_cast<double>(i) / 10.0;
    uint32_t previous = 0;
    for (uint32_t ceiling : {64u, 128u, legacy, 8192u, 32768u}) {
      const uint32_t hole = engine.target_hole_tokens(x, ceiling);
      bounded = bounded && hole <= std::max(ceiling, lim.min_hole_tokens);
      ceiling_monotone = ceiling_monotone && hole >= previous;
      previous = hole;
    }
  }
  check(bounded, "T_hole never exceeds its ceiling");
  check(ceiling_monotone, "T_hole never shrinks as the ceiling grows");

  bool strict = true;
  uint32_t previous = 0;
  for (int i = 1; i <= 10; ++i) {
    const uint32_t hole = engine.target_hole_tokens(static_cast<double>(i) / 10.0);
    if (i > 1 && hole <= previous) strict = false;
    previous = hole;
  }
  check(strict, "T_hole is strictly increasing over C in {0.1,...,1.0}");
}

// Lower capability => strictly smaller hole for every calibrated step, on a
// long body and a wide window so the capability-scaled span is exercised too.
void test_hole_strictly_monotone() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(50000);

  bool strict = true;
  bool lcb_ordered = true;
  uint32_t previous_hole = 0;
  double previous_lcb = -1.0;
  for (double mean : capability_ladder()) {
    const DispatchContract c = engine.compute_contract(make_profile(mean, 4000000), task);
    if (previous_lcb >= 0.0) {
      lcb_ordered = lcb_ordered && (c.capability_lcb > previous_lcb);
      strict = strict && (c.max_hole_tokens > previous_hole);
    }
    previous_hole = c.max_hole_tokens;
    previous_lcb  = c.capability_lcb;
  }
  check(lcb_ordered, "capability LCB strictly increases with calibrated mean");
  check(strict, "T_hole strictly increases at every calibrated ladder step");
}

// Lower capability => decomposition never shallower, and when it is not
// capped it is exactly the minimal covering split of the body.
void test_decomposition_grows_as_capability_drops() {
  const AdaptiveGranularityEngine engine{};
  const uint32_t body = 4096;
  const auto task = make_task(body);

  bool non_decreasing = true;
  bool exact_when_uncapped = true;
  bool capped_is_typed = true;
  uint32_t previous_depth = 0;
  bool first = true;
  const auto& ladder = capability_ladder();
  // Walk from frontier down to the weakest profile: as capability drops the
  // decomposition must never get shallower.
  for (auto it = ladder.rbegin(); it != ladder.rend(); ++it) {
    const DispatchContract c = engine.compute_contract(make_profile(*it), task);
    if (!first) non_decreasing = non_decreasing && (c.decomposition_depth >= previous_depth);
    previous_depth = c.decomposition_depth;
    first = false;

    const uint64_t raw = (static_cast<uint64_t>(body) + c.max_hole_tokens - 1u) /
                         c.max_hole_tokens;
    if (raw <= engine.limits().max_decomposition_depth) {
      // Minimal covering split: depth*hole covers the body, one fewer does not.
      exact_when_uncapped = exact_when_uncapped &&
                            (c.decomposition_depth == raw) &&
                            (static_cast<uint64_t>(c.decomposition_depth) *
                                 c.max_hole_tokens >= body) &&
                            (static_cast<uint64_t>(c.decomposition_depth - 1u) *
                                 c.max_hole_tokens < body);
    } else {
      capped_is_typed = capped_is_typed &&
                        c.decomposition_depth == engine.limits().max_decomposition_depth &&
                        c.nodata_reason ==
                            "NODATA:task-exceeds-max-decomposition-depth-16";
    }
  }
  check(non_decreasing, "decomposition depth never decreases as capability drops");
  check(exact_when_uncapped, "uncapped depth is exactly ceil(body/hole) (minimal cover)");
  check(capped_is_typed, "depth cap is a typed NODATA, never a silent clamp");

  const DispatchContract weakest =
      engine.compute_contract(make_profile(capability_ladder().front()), task);
  const DispatchContract frontier =
      engine.compute_contract(make_profile(capability_ladder().back()), task);
  check(weakest.decomposition_depth > frontier.decomposition_depth,
        "weakest profile decomposes strictly deeper than frontier (" +
            std::to_string(weakest.decomposition_depth) + " > " +
            std::to_string(frontier.decomposition_depth) + ")");
}

// Lower capability => at least as much scaffolding, few-shot and TTC, and no
// less frequent verification.
void test_scaffolding_grows_as_capability_drops() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(1024);

  bool fs_monotone = true, ttc_monotone = true, verify_monotone = true;
  bool tier_monotone = true, grammar_monotone = true;
  bool whitelist_monotone = true, chimera_monotone = true;
  bool previous_set = false;
  DispatchContract previous{};
  const auto& ladder = capability_ladder();
  // Frontier -> weakest: `previous` is always the stronger (higher) profile.
  for (auto it = ladder.rbegin(); it != ladder.rend(); ++it) {
    const DispatchContract c = engine.compute_contract(make_profile(*it), task);
    if (previous_set) {
      fs_monotone = fs_monotone && (c.few_shot_recipe_count >= previous.few_shot_recipe_count);
      ttc_monotone = ttc_monotone && (c.ttc_candidate_width >= previous.ttc_candidate_width);
      verify_monotone = verify_monotone && (c.verify_every_n_holes <= previous.verify_every_n_holes);
      tier_monotone = tier_monotone && (c.scaffold_tier <= previous.scaffold_tier);
      grammar_monotone = grammar_monotone && (c.grammar_strictness <= previous.grammar_strictness);
      whitelist_monotone = whitelist_monotone &&
                           (!previous.inject_symbol_whitelist || c.inject_symbol_whitelist);
      chimera_monotone = chimera_monotone &&
                         (!previous.enable_chimera_merge || c.enable_chimera_merge);
    }
    previous = c;
    previous_set = true;
  }
  check(fs_monotone, "few-shot recipe count never falls as capability drops");
  check(ttc_monotone, "TTC candidate width never narrows as capability drops");
  check(verify_monotone, "verification never gets rarer as capability drops");
  check(tier_monotone, "scaffold tier never relaxes as capability drops");
  check(grammar_monotone, "grammar strictness never relaxes as capability drops");
  check(whitelist_monotone, "symbol whitelist is never dropped as capability drops");
  check(chimera_monotone, "chimera merge is never dropped as capability drops");

  // The step function is non-constant: it moves at both capability thresholds.
  const DispatchContract low =
      engine.compute_contract(make_profile(0.30), task);
  const DispatchContract mid =
      engine.compute_contract(make_profile(0.60), task);
  const DispatchContract high =
      engine.compute_contract(make_profile(0.90), task);
  check(low.few_shot_recipe_count > mid.few_shot_recipe_count &&
            mid.few_shot_recipe_count > high.few_shot_recipe_count,
        "few-shot widths separate the three capability bands");
  check(low.ttc_candidate_width > mid.ttc_candidate_width &&
            mid.ttc_candidate_width > high.ttc_candidate_width,
        "TTC widths separate the three capability bands");
  check(low.scaffold_tier == ScaffoldTier::MicroExplicit &&
            mid.scaffold_tier == ScaffoldTier::StructuredBounded &&
            high.scaffold_tier == ScaffoldTier::WideHorizon,
        "scaffold tier separates the three capability bands");
}

// Every consecutive (weaker, stronger) pair must satisfy the monotonicity law.
void test_p6_invariants_never_relax() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(2048);

  bool all_ok = true;
  int  pairs   = 0;
  std::vector<DispatchContract> contracts;
  for (double mean : capability_ladder()) {
    contracts.push_back(engine.compute_contract(make_profile(mean), task));
  }
  for (std::size_t i = 0; i + 1 < contracts.size(); ++i) {
    const auto report = monotonicity_violations(contracts[i], contracts[i + 1]);
    ++pairs;
    if (!report.ok) {
      all_ok = false;
      for (const auto& v : report.violations)
        std::printf("     pair %zu->%zu violation: %s\n", i, i + 1, v.c_str());
    }
  }
  check(pairs == static_cast<int>(contracts.size()) - 1,
        "monotonicity law audited every consecutive pair");
  check(all_ok, "P6 invariants never relax between consecutive ladder steps");

  const DispatchContract& weakest = contracts.front();
  const DispatchContract& frontier = contracts.back();
  check(weakest.grammar_strictness <= frontier.grammar_strictness,
        "weakest grammar is at least as strict as frontier");
  check(weakest.verify_every_n_holes <= frontier.verify_every_n_holes,
        "weakest verification is at least as frequent as frontier");
  check(weakest.inject_symbol_whitelist && !frontier.inject_symbol_whitelist,
        "weakest keeps the symbol whitelist the frontier drops");
  check(weakest.enable_chimera_merge && !frontier.enable_chimera_merge,
        "weakest keeps chimera merge the frontier drops");
  check(weakest.scaffold_tier <= frontier.scaffold_tier,
        "weakest scaffold is at least as strict as frontier");

  // A deliberately broken pair must be caught: the law is not vacuous.
  DispatchContract relaxed = weakest;
  relaxed.max_hole_tokens = frontier.max_hole_tokens + 1;
  relaxed.verify_every_n_holes = frontier.verify_every_n_holes + 1;
  const auto caught = monotonicity_violations(relaxed, frontier);
  check(!caught.ok && caught.violations.size() >= 2,
        "monotonicity law rejects a relaxed contract pair (cutwire)");
}

// 4B (low LCB) must be decomposed tighter than a frontier profile.
void test_four_b_versus_frontier() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(1200);

  const DispatchContract weak   = engine.compute_contract(make_profile(0.35), task);
  const DispatchContract strong = engine.compute_contract(make_profile(0.85), task);

  check(weak.capability_lcb < strong.capability_lcb, "4B: LCB below frontier LCB");
  check(weak.max_hole_tokens < strong.max_hole_tokens,
        "4B: smaller AST hole (" + std::to_string(weak.max_hole_tokens) + " < " +
            std::to_string(strong.max_hole_tokens) + ")");
  check(weak.decomposition_depth >= strong.decomposition_depth,
        "4B: decomposition at least as deep");
  check(weak.few_shot_recipe_count > strong.few_shot_recipe_count,
        "4B: more few-shot recipes");
  check(weak.ttc_candidate_width > strong.ttc_candidate_width,
        "4B: wider TTC candidate width");
  check(weak.scaffold_tier <= strong.scaffold_tier, "4B: scaffold at least as strict");
  check(weak.verify_every_n_holes <= strong.verify_every_n_holes,
        "4B: verification at least as frequent");
  check(weak.grammar_strictness <= strong.grammar_strictness,
        "4B: grammar at least as strict");

  const auto report = monotonicity_violations(weak, strong);
  check(report.ok, "4B: monotonicity law holds (no relaxed invariant)");
  for (const auto& v : report.violations) std::printf("     violation: %s\n", v.c_str());

  const DispatchContract multi =
      engine.compute_contract(make_profile(0.85), make_task(1200, /*multi_file=*/true));
  check(multi.edit_mode == cyber::iso::EditMode::MultiFileChangeset,
        "frontier multi-file task gets MultiFileChangeset");
  check(weak.edit_mode == cyber::iso::EditMode::AstHoleMicroFill,
        "4B gets the tightest micro-hole edit mode");
}

// The hole ceiling is a function of capability, task body and window - not a
// constant. A frontier profile on a 50k body gets a multi-10k hole and shallow
// decomposition; a 4B profile on the same body/window stays micro.
void test_capability_scaled_hole_ceiling() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(50000);

  // Same task, same 4M window, same reasoning ratio: only capability differs.
  const ModelIsoProfile frontier = make_profile(0.90, 4000000, 0.5);
  const ModelIsoProfile small    = make_profile(0.35, 4000000, 0.5);
  const DispatchContract f = engine.compute_contract(frontier, task);
  const DispatchContract s = engine.compute_contract(small, task);

  check(f.max_hole_tokens >= 8192,
        "frontier on a 50k body gets a multi-10k hole (" +
            std::to_string(f.max_hole_tokens) + " >= 8192)");
  check(f.decomposition_depth <= 7,
        "frontier on a 50k body decomposes at most 7 deep (" +
            std::to_string(f.decomposition_depth) + " <= 7)");
  check(s.max_hole_tokens <= 1024,
        "4B on the same 50k body stays at <= 1024 (" +
            std::to_string(s.max_hole_tokens) + ")");
  check(s.max_hole_tokens < f.max_hole_tokens,
        "capability alone separates the hole sizes");
  check(s.decomposition_depth >= f.decomposition_depth,
        "4B decomposes at least as deep as the frontier");

  // The output budget covers hole + reasoning exactly (neither clamp bites).
  const uint32_t expected_out = static_cast<uint32_t>(
      std::ceil(1.5 * static_cast<double>(f.max_hole_tokens) * 1.5));
  check(f.max_output_tokens == expected_out,
        "frontier output budget is ceil(1.5*hole*(1+rho)) (" +
            std::to_string(f.max_output_tokens) + " == " +
            std::to_string(expected_out) + ")");
  check(f.max_output_tokens <= engine.limits().max_output_tokens,
        "frontier output budget never exceeds the declared maximum");

  // Ceiling moves with the task body, the window and the presence of a body.
  const uint32_t wide_body   = engine.hole_ceiling_tokens(frontier, task);
  const uint32_t small_body  = engine.hole_ceiling_tokens(frontier, make_task(512));
  const uint32_t small_win   = engine.hole_ceiling_tokens(make_profile(0.90, 8192, 0.5), task);
  const uint32_t no_body     = engine.hole_ceiling_tokens(frontier, TaskComplexityVector{});
  check(wide_body > small_body,
        "ceiling grows with the task body (" + std::to_string(wide_body) + " > " +
            std::to_string(small_body) + ")");
  check(small_win < wide_body,
        "ceiling shrinks with the window (" + std::to_string(small_win) + " < " +
            std::to_string(wide_body) + ")");
  check(no_body <= engine.limits().legacy_max_hole_tokens,
        "an unmeasured body keeps the legacy ceiling (NODATA, never unbounded)");

  // On a tight window the plan still fits: prompt + generated output <= window.
  const DispatchContract tight =
      engine.compute_contract(make_profile(0.90, 8192, 0.5), task);
  check(tight.effective_prompt_budget + tight.max_output_tokens <= 8192,
        "prompt budget + output budget fits an 8k window (" +
            std::to_string(tight.effective_prompt_budget) + " + " +
            std::to_string(tight.max_output_tokens) + " <= 8192)");
}

// Window down => hole non-increasing; capability down => hole non-increasing,
// both on the long body where the scaled span actually matters.
void test_window_and_capability_monotone_on_long_body() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(50000);

  bool window_monotone = true;
  uint32_t previous = 0xffffffffu;
  for (uint64_t window : {4000000ull, 262144ull, 65536ull, 32768ull, 8192ull, 4096ull}) {
    const uint32_t hole =
        engine.compute_contract(make_profile(0.90, window, 0.5), task).max_hole_tokens;
    window_monotone = window_monotone && hole <= previous;
    previous = hole;
  }
  check(window_monotone, "window down never widens the hole");

  bool capability_monotone = true;
  previous = 0xffffffffu;
  const auto& ladder = capability_ladder();
  for (auto it = ladder.rbegin(); it != ladder.rend(); ++it) {
    const uint32_t hole =
        engine.compute_contract(make_profile(*it, 4000000, 0.5), task).max_hole_tokens;
    capability_monotone = capability_monotone && hole <= previous;
    previous = hole;
  }
  check(capability_monotone,
        "capability down never widens the hole (50k body, 4M window)");
}

// A frontier profile must reach the WideHorizon tier.
void test_frontier_wide_horizon() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(256);

  const DispatchContract frontier =
      engine.compute_contract(make_profile(0.90), task);
  check(frontier.scaffold_tier == ScaffoldTier::WideHorizon,
        "frontier profile gets WideHorizon");
  check(frontier.grammar_strictness == GrammarStrictness::BalancedAstGuard,
        "frontier grammar is BalancedAstGuard");
  check(frontier.few_shot_recipe_count == 0 && frontier.ttc_candidate_width == 1,
        "frontier uses no few-shot and a single TTC candidate");
  check(frontier.verify_every_n_holes == 2,
        "frontier verifies every second hole (not every hole)");
  check(!frontier.inject_symbol_whitelist && !frontier.enable_chimera_merge,
        "frontier drops whitelist and chimera merge");
}

// An uncalibrated profile carries the Beta(1,1) conservative prior, never a
// hardcoded 0.5 or 0.9, and is treated as the most conservative tier.
void test_uncalibrated_gets_conservative_prior() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(128);

  const ModelIsoProfile uncalibrated{};
  const double axis_lcb = uncalibrated.ast_patch_accuracy.lcb();
  const double expected = 0.30 * axis_lcb + 0.25 * axis_lcb + 0.20 * axis_lcb +
                          0.15 * axis_lcb + 0.10 * axis_lcb;
  check(approx(uncalibrated.capability_lcb(), expected),
        "uncalibrated capability LCB is the weighted Beta(1,1) lower bound");
  check(uncalibrated.capability_lcb() > 0.0 && uncalibrated.capability_lcb() < 0.10,
        "uncalibrated prior LCB is non-vacuous and conservative");

  const DispatchContract c = engine.compute_contract(uncalibrated, task);
  check(approx(c.capability_lcb, uncalibrated.capability_lcb()),
        "contract carries the profile LCB, not a substituted constant");
  check(c.capability_lcb != 0.5 && c.capability_lcb != 0.9,
        "uncalibrated LCB is never a hardcoded 0.5/0.9");
  check(c.max_hole_tokens == engine.limits().min_hole_tokens,
        "uncalibrated model gets the tightest AST hole");
  check(c.scaffold_tier == ScaffoldTier::MicroExplicit &&
            c.grammar_strictness == GrammarStrictness::HardWireAndMask,
        "uncalibrated model gets the most conservative scaffold/grammar");
  check(c.few_shot_recipe_count == 3 && c.ttc_candidate_width == 3 &&
            c.verify_every_n_holes == 1,
        "uncalibrated model gets maximum recipes/TTC and per-hole verification");
  check(c.inject_symbol_whitelist && c.enable_chimera_merge,
        "uncalibrated model keeps every guard");

  // No model-name conditioning: identical priors under a different name give
  // identical dispatch fields (the digest still binds the name).
  ModelIsoProfile renamed = uncalibrated;
  renamed.provider = "frontier-cloud";
  renamed.model    = "gpt-hypothetical";
  const DispatchContract r = engine.compute_contract(renamed, task);
  check(r.max_hole_tokens == c.max_hole_tokens &&
            r.decomposition_depth == c.decomposition_depth &&
            r.few_shot_recipe_count == c.few_shot_recipe_count &&
            r.ttc_candidate_width == c.ttc_candidate_width &&
            r.scaffold_tier == c.scaffold_tier &&
            approx(r.capability_lcb, c.capability_lcb),
        "dispatch depends on the priors, not the model name");
  check(r.contract_sha256 != c.contract_sha256,
        "contract digest still binds provider/model");

  // The conservative prior differs from calibrated 0.5 and 0.9 profiles.
  const DispatchContract at_half = engine.compute_contract(make_profile(0.50), task);
  const DispatchContract at_nine = engine.compute_contract(make_profile(0.90), task);
  check(c.capability_lcb != at_half.capability_lcb &&
            c.capability_lcb != at_nine.capability_lcb,
        "uncalibrated LCB is distinct from calibrated 0.5 and 0.9");
}

// A calibrated hole cap may only tighten; it is honoured exactly.
void test_calibrated_hole_cap_only_tightens() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(1024);

  const DispatchContract uncapped =
      engine.compute_contract(make_profile(0.85), task);
  const DispatchContract capped =
      engine.compute_contract(make_profile(0.85, 8192, 0.0, 0, /*hole_cap=*/100), task);
  check(capped.max_hole_tokens == 100,
        "calibrated hole cap 100 is honoured exactly");
  check(capped.max_hole_tokens <= uncapped.max_hole_tokens,
        "calibrated hole cap never widens the hole");
  check(capped.decomposition_depth >= uncapped.decomposition_depth,
        "calibrated hole cap never shallows decomposition");

  // A cap above the target changes nothing.
  const DispatchContract loose_cap =
      engine.compute_contract(make_profile(0.85, 8192, 0.0, 0, /*hole_cap=*/4096), task);
  check(loose_cap.max_hole_tokens == uncapped.max_hole_tokens,
        "a cap above the target leaves the hole unchanged");

  // A cap on a weak profile cannot raise its hole.
  const DispatchContract weak_capped =
      engine.compute_contract(make_profile(0.10, 8192, 0.0, 0, /*hole_cap=*/4096), task);
  const DispatchContract weak_uncapped =
      engine.compute_contract(make_profile(0.10), task);
  check(weak_capped.max_hole_tokens == weak_uncapped.max_hole_tokens,
        "a high cap never raises a weak profile's hole");
}

// An 8k window must never produce a prompt budget at or above the window.
void test_eight_k_prompt_budget() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(256);

  const DispatchContract uncal = engine.compute_contract(make_profile(0.55, 8192), task);
  check(uncal.effective_prompt_budget > 0, "8k: prompt budget positive");
  check(uncal.effective_prompt_budget < 8192, "8k: prompt budget below 8k window");

  const DispatchContract cal =
      engine.compute_contract(make_profile(0.55, 8192, 0.0, 8192), task);
  check(cal.effective_prompt_budget <= uncal.effective_prompt_budget,
        "8k: calibrated cliff never raises the budget");
  check(cal.effective_prompt_budget < 8192, "8k: calibrated budget below 8k window");

  const DispatchContract wide =
      engine.compute_contract(make_profile(0.55, 32768), task);
  check(wide.effective_prompt_budget > uncal.effective_prompt_budget,
        "a wider window never shrinks the prompt budget");
}

// A body far beyond the hole cap saturates depth at 16 and reports NODATA.
void test_huge_body_depth_cap_nodata() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(1024u * 100u);

  const DispatchContract c = engine.compute_contract(make_profile(0.35), task);
  check(c.decomposition_depth == 16, "huge body: depth capped at 16");
  check(c.nodata_reason == "NODATA:task-exceeds-max-decomposition-depth-16",
        "huge body: NODATA:task-exceeds-max-decomposition-depth-16");
}

// Output headroom must grow with the reasoning ratio (Savant truncation guard).
void test_output_headroom_reasoning() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(256);

  const DispatchContract no_reasoning =
      engine.compute_contract(make_profile(0.85, 8192, 0.0), task);
  const DispatchContract heavy_reasoning =
      engine.compute_contract(make_profile(0.85, 8192, 1.5), task);

  check(heavy_reasoning.max_output_tokens > no_reasoning.max_output_tokens,
        "output headroom grows with reasoning ratio (" +
            std::to_string(no_reasoning.max_output_tokens) + " < " +
            std::to_string(heavy_reasoning.max_output_tokens) + ")");
  check(no_reasoning.max_output_tokens >= 512, "output headroom honours lower clamp");

  bool bounded = true;
  for (double ratio : {0.0, 0.5, 1.5, 10.0}) {
    const DispatchContract c = engine.compute_contract(make_profile(0.90, 8192, ratio), task);
    bounded = bounded && c.max_output_tokens <= engine.limits().max_output_tokens;
  }
  check(bounded, "output headroom never exceeds the documented maximum");
}

// Reasoning effort must stay inside the provider-advertised set.
void test_effort_normalization() {
  const AdaptiveGranularityEngine engine{};
  ModelIsoProfile p = make_profile(0.55);
  p.supports_reasoning_effort = true;
  p.allowed_efforts          = {"low", "high", "max"};

  bool all_allowed = true;
  for (double uncertainty : {0.0, 0.10, 0.50, 0.90, 1.0}) {
    TaskComplexityVector t{};
    t.target_body_tokens    = 128;
    t.epistemic_uncertainty = uncertainty;
    const DispatchContract c = engine.compute_contract(p, t);
    bool found = false;
    for (const auto& e : p.allowed_efforts) found = found || (e == c.normalized_effort);
    all_allowed = all_allowed && found;
  }
  check(all_allowed, "normalized_effort stays within allowed set");

  p.allowed_efforts = {"only"};
  TaskComplexityVector t{};
  t.target_body_tokens = 128;
  t.epistemic_uncertainty = 1.0;
  check(engine.compute_contract(p, t).normalized_effort == "only",
        "a single allowed effort is always selected");
}

// Contract digest must be a real SHA-256 and must change with the contract.
void test_contract_digest() {
  const AdaptiveGranularityEngine engine{};
  const auto task = make_task(512);

  const DispatchContract a = engine.compute_contract(make_profile(0.35), task);
  const DispatchContract b = engine.compute_contract(make_profile(0.85), task);
  const DispatchContract a2 = engine.compute_contract(make_profile(0.35), task);

  check(a.contract_sha256.size() == 64, "contract sha256 is 64 hex chars");
  check(a.contract_sha256 == a2.contract_sha256, "contract sha256 is deterministic");
  check(a.contract_sha256 != b.contract_sha256, "contract sha256 changes with capability");
}

// Shrink-and-retry: the cap halves, floors, and never grows; the typed reason
// round-trips across the cycle boundary.
void test_shrink_policy_cap_halving() {
  const ShrinkPolicy policy{};
  const std::vector<std::string> no_survivors{};

  check(policy.max_changed_lines == 20 && policy.max_retries == 3 &&
            policy.min_hole_cap_tokens == 64,
        "shrink: documented defaults (scope cap 20, 3 retries, 64-token floor)");

  // 64 is a RETRY floor, never the initial cap: the first retry of a large
  // parent halves it, and an unset parent starts from initial_hole_cap_tokens.
  check(policy.initial_hole_cap_tokens > policy.min_hole_cap_tokens,
        "shrink: the floor is not the initial cap");
  const ShrinkDecision from_frontier =
      plan_shrink_retry(policy, 56, 1, 16384, no_survivors);
  check(from_frontier.retry && from_frontier.new_hole_cap == 8192,
        "shrink: a frontier-sized parent halves to 8192, not to the floor");
  const ShrinkDecision from_unset =
      plan_shrink_retry(policy, 56, 1, 0, no_survivors);
  check(from_unset.new_hole_cap == policy.initial_hole_cap_tokens / 2,
        "shrink: an unset parent starts from the documented initial cap");

  // At the cap with no equivalent survivor: no retry.
  ShrinkDecision d =
      plan_shrink_retry(policy, policy.max_changed_lines, 1, 256, no_survivors);
  check(!d.retry && d.trigger == ShrinkTrigger::None,
        "shrink: at-cap scope with no equivalent survivor does not retry");
  check(d.reason.empty(), "shrink: a non-decision carries no ledger reason");

  // Scope trigger: exact ledger line shape.
  d = plan_shrink_retry(policy, 56, 1, 256, no_survivors);
  check(d.retry && d.previous_hole_cap == 256 && d.new_hole_cap == 128,
        "shrink: first retry halves 256 -> 128");
  check(d.reason == "RETRY_SHRINK:scope=56>20:attempt=1:new_hole_cap=128",
        "shrink: typed ledger reason is RETRY_SHRINK:scope=56>20:attempt=1:new_hole_cap=128 [" +
            d.reason + "]");
  check(d.new_line_cap == 28, "shrink: a 56-line scope targets 28 lines");

  // Halving ladder reaches the floor and never increases.
  uint32_t cap = 512;
  bool halving_ok = true;
  bool monotone = true;
  for (uint32_t attempt = 1; attempt <= policy.max_retries; ++attempt) {
    const ShrinkDecision step =
        plan_shrink_retry(policy, 56, attempt, cap, no_survivors);
    if (!step.retry) {
      halving_ok = false;
      break;
    }
    if (step.new_hole_cap > cap) monotone = false;
    if (step.new_hole_cap != std::max(policy.min_hole_cap_tokens, cap / 2)) {
      halving_ok = false;
    }
    cap = step.new_hole_cap;
  }
  check(halving_ok, "shrink: every retry halves the hole cap");
  check(monotone, "shrink: the hole cap never increases across retries");
  check(cap == policy.min_hole_cap_tokens,
        "shrink: the ladder lands exactly on the 64-token floor");
  const ShrinkDecision below_floor =
      plan_shrink_retry(policy, 56, 1, 32, no_survivors);
  check(below_floor.new_hole_cap == policy.min_hole_cap_tokens,
        "shrink: a cap below the floor is raised only to the floor, never above it");

  // Equivalent/unobservable survivor triggers even for a tiny scope.
  d = plan_shrink_retry(policy, 2, 1, 256,
                        {"SURVIVED_COVERED", "SUSPECTED_EQUIVALENT"});
  check(d.retry && d.trigger == ShrinkTrigger::EquivalentSurvivors,
        "shrink: an equivalent survivor alone triggers the retry");
  check(d.reason.find("equiv=1") != std::string::npos &&
            d.reason.find("scope=") == std::string::npos,
        "shrink: equivalent-only reason names equiv=, not a false scope overrun [" +
            d.reason + "]");
  check(d.new_line_cap == policy.min_changed_lines,
        "shrink: the diff-line target halves but never drops below the 8-line floor");
  check(survivor_is_equivalent_or_unobservable("PROVEN_EQUIVALENT") &&
            survivor_is_equivalent_or_unobservable("UNOBSERVABLE:contract") &&
            !survivor_is_equivalent_or_unobservable("SURVIVED_COVERED"),
        "shrink: equivalent/unobservable classification is recognized, a real survivor is not");

  // Attempt bound: the retry count never exceeds max_retries.
  d = plan_shrink_retry(policy, 56, policy.max_retries + 1, 256, no_survivors);
  check(!d.retry, "shrink: no retry past max_retries (bounded)");

  // Parse round-trip and cross-cycle monotonicity.
  ShrinkRetryState state;
  check(parse_shrink_retry(
            "RED:MUTATION_BELOW_85PCT:RETRY_SHRINK:scope=56>20:attempt=2:new_hole_cap=64",
            &state) &&
            state.attempt == 2 && state.hole_cap_tokens == 64,
        "shrink: the typed reason round-trips attempt and hole cap");
  check(!parse_shrink_retry("RED:MUTATION_BELOW_85PCT", &state),
        "shrink: a reason without RETRY_SHRINK parses as absent");
  const ShrinkDecision again =
      plan_shrink_retry(policy, 56, state.attempt + 1, state.hole_cap_tokens, no_survivors);
  check(again.retry && again.new_hole_cap <= state.hole_cap_tokens,
        "shrink: reparsed state can never widen the cap");
}

}  // namespace

int main(int argc, char** argv) {
  // Cutwire registration (Plan 31 CW_31_34) invokes:
  //   ./build/test_adaptive_granularity --case monotone_hole_tightening
  if (argc >= 3 && std::string(argv[1]) == "--case") {
    const std::string requested = argv[2];
    if (requested == "monotone_hole_tightening") {
      test_hole_strictly_monotone();
    } else if (requested == "four_b_vs_frontier") {
      test_four_b_versus_frontier();
    } else if (requested == "capability_scaled_ceiling") {
      test_capability_scaled_hole_ceiling();
    } else if (requested == "window_and_capability_monotone") {
      test_window_and_capability_monotone_on_long_body();
    } else if (requested == "window_8k_budget") {
      test_eight_k_prompt_budget();
    } else if (requested == "huge_body_depth_cap") {
      test_huge_body_depth_cap_nodata();
    } else if (requested == "output_headroom") {
      test_output_headroom_reasoning();
    } else if (requested == "effort_normalization") {
      test_effort_normalization();
    } else if (requested == "contract_digest") {
      test_contract_digest();
    } else if (requested == "target_hole_spec") {
      test_target_hole_spec();
    } else if (requested == "decomposition_grows") {
      test_decomposition_grows_as_capability_drops();
    } else if (requested == "scaffolding_grows") {
      test_scaffolding_grows_as_capability_drops();
    } else if (requested == "p6_invariants") {
      test_p6_invariants_never_relax();
    } else if (requested == "frontier_wide_horizon") {
      test_frontier_wide_horizon();
    } else if (requested == "uncalibrated_prior") {
      test_uncalibrated_gets_conservative_prior();
    } else if (requested == "calibrated_cap") {
      test_calibrated_hole_cap_only_tightens();
    } else if (requested == "shrink_policy") {
      test_shrink_policy_cap_halving();
    } else {
      std::printf("FAIL: unknown case '%s'\n", requested.c_str());
      return 2;
    }
    if (failures == 0) {
      std::printf("PASS: case %s\n", requested.c_str());
      return 0;
    }
    std::printf("FAIL: case %s (%d checks)\n", requested.c_str(), failures);
    return 1;
  }

  test_target_hole_spec();
  test_four_b_versus_frontier();
  test_capability_scaled_hole_ceiling();
  test_window_and_capability_monotone_on_long_body();
  test_hole_strictly_monotone();
  test_decomposition_grows_as_capability_drops();
  test_scaffolding_grows_as_capability_drops();
  test_p6_invariants_never_relax();
  test_frontier_wide_horizon();
  test_uncalibrated_gets_conservative_prior();
  test_calibrated_hole_cap_only_tightens();
  test_eight_k_prompt_budget();
  test_huge_body_depth_cap_nodata();
  test_output_headroom_reasoning();
  test_effort_normalization();
  test_contract_digest();
  test_shrink_policy_cap_halving();

  if (failures == 0) {
    std::printf("PASS: all adaptive-granularity checks\n");
    return 0;
  }
  std::printf("FAIL: %d adaptive-granularity checks\n", failures);
  return 1;
}
