// Plan 31 · Layer 3 · AdaptiveGranularityEngine implementation.
#include "cyber/adaptive_granularity.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <sstream>
#include <string>
#include <string_view>

#include "cyber/core.hpp"

namespace cyber::iso {
namespace {

uint32_t clamp_u32(uint64_t value, uint32_t lo, uint32_t hi) noexcept {
  return static_cast<uint32_t>(std::min<uint64_t>(std::max<uint64_t>(value, lo), hi));
}

std::string canonical_contract(const DispatchContract& c) {
  std::ostringstream os;
  os << "v=1\n"
     << "provider=" << c.provider << '\n'
     << "model=" << c.model << '\n'
     << "lcb_nanos=" << static_cast<long long>(std::llround(c.capability_lcb * 1e9)) << '\n'
     << "prompt_budget=" << c.effective_prompt_budget << '\n'
     << "hole=" << c.max_hole_tokens << '\n'
     << "out=" << c.max_output_tokens << '\n'
     << "effort=" << c.normalized_effort << '\n'
     << "depth=" << c.decomposition_depth << '\n'
     << "fewshot=" << c.few_shot_recipe_count << '\n'
     << "ttc=" << c.ttc_candidate_width << '\n'
     << "verify_n=" << c.verify_every_n_holes << '\n'
     << "edit=" << static_cast<unsigned>(c.edit_mode) << '\n'
     << "scaffold=" << static_cast<unsigned>(c.scaffold_tier) << '\n'
     << "grammar=" << static_cast<unsigned>(c.grammar_strictness) << '\n'
     << "whitelist=" << (c.inject_symbol_whitelist ? 1 : 0) << '\n'
     << "chimera=" << (c.enable_chimera_merge ? 1 : 0) << '\n'
     << "nodata=" << c.nodata_reason << '\n';
  return os.str();
}

}  // namespace

uint64_t AdaptiveGranularityEngine::effective_prompt_budget(
    const ModelIsoProfile& profile) const noexcept {
  // B_ctx(m) = min(brainfog_usable_tokens(W_nom), 0.85 * W_eff).
  const uint64_t nominal_usable = brainfog_usable_tokens(profile.nominal_window_tokens);
  uint64_t prompt_budget = nominal_usable;
  if (profile.effective_context_cliff > 0) {
    const uint64_t cliff_budget = static_cast<uint64_t>(std::floor(
        static_cast<double>(profile.effective_context_cliff) * limits_.cliff_budget_fraction));
    prompt_budget = std::min(prompt_budget, cliff_budget);
  }
  return prompt_budget;
}

uint32_t AdaptiveGranularityEngine::hole_ceiling_tokens(
    const ModelIsoProfile& profile, const TaskComplexityVector& task) const noexcept {
  const uint64_t min_hole = limits_.min_hole_tokens;
  const uint64_t legacy   = std::max<uint64_t>(min_hole, limits_.legacy_max_hole_tokens);

  // The absolute ceiling is a full output budget in code tokens.
  uint64_t ceiling = std::max<uint64_t>(min_hole, limits_.max_hole_tokens);
  ceiling = std::min<uint64_t>(ceiling, std::max<uint64_t>(min_hole, limits_.max_output_tokens));

  // A hole never needs to be wider than the body it covers. An unmeasured body
  // (0) is typed absence: keep the legacy ceiling instead of inventing room.
  if (task.target_body_tokens > 0) {
    ceiling = std::min<uint64_t>(ceiling, task.target_body_tokens);
  } else {
    ceiling = std::min<uint64_t>(ceiling, legacy);
  }

  // Convert the output budget (hole + reasoning) back into a code-token
  // ceiling. This is the assumption shared with the DispatchContract output
  // budget: limits().max_output_tokens is what one response may emit.
  const double reasoning_ratio = std::max(0.0, profile.mean_reasoning_overhead_ratio);
  const double headroom = std::max(1.0, limits_.output_headroom_factor * (1.0 + reasoning_ratio));
  ceiling = std::min<uint64_t>(
      ceiling, static_cast<uint64_t>(std::floor(
                   static_cast<double>(limits_.max_output_tokens) / headroom)));

  // Prompt + generated output must fit the nominal window.
  const uint64_t prompt = effective_prompt_budget(profile);
  const uint64_t window = profile.nominal_window_tokens;
  const uint64_t room   = window > prompt ? window - prompt : 0;
  ceiling = std::min<uint64_t>(
      ceiling, static_cast<uint64_t>(std::floor(static_cast<double>(room) / headroom)));

  return static_cast<uint32_t>(std::max<uint64_t>(min_hole, ceiling));
}

uint32_t AdaptiveGranularityEngine::target_hole_tokens(double capability_lcb) const noexcept {
  return target_hole_tokens(capability_lcb, limits_.max_hole_tokens);
}

uint32_t AdaptiveGranularityEngine::target_hole_tokens(double capability_lcb,
                                                       uint32_t ceiling_tokens) const noexcept {
  const double lcb  = std::clamp(capability_lcb, 0.0, 1.0);
  const double lo   = static_cast<double>(limits_.min_hole_tokens);
  const double leg  = std::max(lo, static_cast<double>(limits_.legacy_max_hole_tokens));
  const double hi   = std::max(lo, static_cast<double>(ceiling_tokens));
  const double c2   = lcb * lcb;
  // Legacy quadratic span, then (only above the legacy ceiling) the extra span
  // gated by C^2 again. Both coefficients are non-negative, so the curve is
  // non-decreasing in C for any ceiling; the clamp to hi keeps it monotone in
  // the ceiling for ceilings below the legacy span too.
  double raw = lo + (leg - lo) * c2;
  if (hi > leg) raw += (hi - leg) * c2 * c2;
  raw = std::min(raw, hi);
  return static_cast<uint32_t>(std::clamp(std::floor(raw), lo, hi));
}

DispatchContract AdaptiveGranularityEngine::compute_contract(
    const ModelIsoProfile& profile, const TaskComplexityVector& task) const {
  DispatchContract c{};
  c.provider       = profile.provider;
  c.model          = profile.model;
  c.capability_lcb = std::clamp(profile.capability_lcb(), 0.0, 1.0);

  c.effective_prompt_budget = effective_prompt_budget(profile);

  // T_hole(m): capability curve over a ceiling the profile and task justify,
  // then tightened by a calibrated measurement (a cap, never a scale).
  uint32_t hole = target_hole_tokens(c.capability_lcb, hole_ceiling_tokens(profile, task));
  if (profile.calibrated_hole_cap_tok > 0) {
    hole = std::min(hole, profile.calibrated_hole_cap_tok);
  }
  c.max_hole_tokens = std::max<uint32_t>(hole, 1u);

  // T_out(m) = ceil(headroom * T_hole * (1 + rho_reason)), clamped. The hole
  // ceiling already reserved this headroom, so the upper clamp is a guard,
  // not a truncation of a legitimately planned hole.
  const double reasoning_ratio = std::max(0.0, profile.mean_reasoning_overhead_ratio);
  const double out_raw =
      limits_.output_headroom_factor * static_cast<double>(c.max_hole_tokens) *
      (1.0 + reasoning_ratio);
  c.max_output_tokens  = clamp_u32(
      static_cast<uint64_t>(std::ceil(out_raw)), limits_.min_output_tokens,
      limits_.max_output_tokens);

  // Recursive decomposition: k = ceil(body / T_hole), capped at
  // limits_.max_decomposition_depth (16 by default).
  const uint32_t body =
      std::max<uint32_t>(1u, task.target_body_tokens);
  const uint64_t raw_depth =
      (static_cast<uint64_t>(body) + c.max_hole_tokens - 1u) / c.max_hole_tokens;
  c.decomposition_depth = static_cast<uint32_t>(
      std::min<uint64_t>(raw_depth, limits_.max_decomposition_depth));
  if (raw_depth > limits_.max_decomposition_depth) {
    // A bounded recursion depth is a deliberate lease/stack invariant, not a
    // hole-size artifact: keep it and report the saturation as typed absence.
    c.nodata_reason = "NODATA:task-exceeds-max-decomposition-depth-" +
                      std::to_string(limits_.max_decomposition_depth);
  }

  // Inverse scaffolding: tighter holes, stricter grammar, more candidates and
  // more frequent verification as capability falls.
  if (c.capability_lcb < 0.50) {
    c.scaffold_tier           = ScaffoldTier::MicroExplicit;
    c.grammar_strictness      = GrammarStrictness::HardWireAndMask;
    c.few_shot_recipe_count   = 3;
    c.ttc_candidate_width     = 3;
    c.verify_every_n_holes    = 1;
    c.inject_symbol_whitelist = true;
    c.enable_chimera_merge    = true;
    c.edit_mode               = EditMode::AstHoleMicroFill;
  } else if (c.capability_lcb < 0.75) {
    c.scaffold_tier           = ScaffoldTier::StructuredBounded;
    c.grammar_strictness      = GrammarStrictness::StrictSchemaPost;
    c.few_shot_recipe_count   = 1;
    c.ttc_candidate_width     = 2;
    c.verify_every_n_holes    = 1;
    c.inject_symbol_whitelist = true;
    c.enable_chimera_merge    = true;
    c.edit_mode               = (profile.diff_anchor_accuracy.mean() >= 0.80)
                                    ? EditMode::AnchoredBlockPatch
                                    : EditMode::WholeFunctionRewrite;
  } else {
    c.scaffold_tier           = ScaffoldTier::WideHorizon;
    c.grammar_strictness      = GrammarStrictness::BalancedAstGuard;
    c.few_shot_recipe_count   = 0;
    c.ttc_candidate_width     = 1;
    c.verify_every_n_holes    = 2;
    c.inject_symbol_whitelist = false;
    c.enable_chimera_merge    = false;
    c.edit_mode               = (task.requires_multi_file &&
                          profile.diff_anchor_accuracy.mean() >= 0.80)
                                    ? EditMode::MultiFileChangeset
                                    : EditMode::AnchoredBlockPatch;
  }

  // Reasoning effort is normalized strictly inside the provider's allowed set.
  if (profile.supports_reasoning_effort && !profile.allowed_efforts.empty()) {
    const size_t n = profile.allowed_efforts.size();
    size_t idx = 0;
    if (task.epistemic_uncertainty > 0.65)      idx = n - 1;
    else if (task.epistemic_uncertainty > 0.30) idx = n / 2;
    c.normalized_effort = profile.allowed_efforts[std::min(idx, n - 1)];
  }

  c.contract_sha256 = cyber::core::sha256_hex(canonical_contract(c));
  return c;
}

MonotonicityReport monotonicity_violations(const DispatchContract& weaker,
                                           const DispatchContract& stronger) {
  MonotonicityReport report{};
  auto violate = [&report](std::string what) {
    report.ok = false;
    report.violations.push_back(std::move(what));
  };

  // A weaker model must never receive a *wider* hole or shallower decomposition.
  if (weaker.max_hole_tokens > stronger.max_hole_tokens) {
    violate("hole-size-relaxed");
  }
  if (weaker.decomposition_depth < stronger.decomposition_depth) {
    violate("decomposition-shallower");
  }
  // ...nor less scaffolding, fewer recipes/candidates, rarer verification.
  if (weaker.few_shot_recipe_count < stronger.few_shot_recipe_count) {
    violate("few-shot-reduced");
  }
  if (weaker.ttc_candidate_width < stronger.ttc_candidate_width) {
    violate("ttc-width-reduced");
  }
  if (weaker.verify_every_n_holes > stronger.verify_every_n_holes) {
    violate("verification-relaxed");
  }
  if (weaker.scaffold_tier > stronger.scaffold_tier) {
    violate("scaffold-relaxed");
  }
  if (weaker.grammar_strictness > stronger.grammar_strictness) {
    violate("grammar-relaxed");
  }
  if (!weaker.inject_symbol_whitelist && stronger.inject_symbol_whitelist) {
    violate("symbol-whitelist-dropped");
  }
  if (!weaker.enable_chimera_merge && stronger.enable_chimera_merge) {
    violate("chimera-merge-dropped");
  }
  return report;
}

const char* to_string(ShrinkTrigger trigger) noexcept {
  switch (trigger) {
    case ShrinkTrigger::None:                return "none";
    case ShrinkTrigger::ScopeExceeded:       return "scope-exceeded";
    case ShrinkTrigger::EquivalentSurvivors: return "equivalent-survivors";
    case ShrinkTrigger::Both:                return "scope-and-equivalent";
  }
  return "none";
}

bool survivor_is_equivalent_or_unobservable(std::string_view classification) noexcept {
  std::string upper;
  upper.reserve(classification.size());
  for (const char c : classification) {
    upper.push_back(static_cast<char>(
        std::toupper(static_cast<unsigned char>(c))));
  }
  return upper.find("EQUIVALENT") != std::string::npos ||
         upper.find("UNOBSERVABLE") != std::string::npos;
}

ShrinkDecision plan_shrink_retry(const ShrinkPolicy& policy,
                                 uint32_t scope_lines,
                                 uint32_t next_attempt,
                                 uint32_t current_hole_cap,
                                 const std::vector<std::string>& survivor_classifications) {
  ShrinkDecision decision;
  decision.attempt = next_attempt;
  decision.scope_lines = scope_lines;

  uint32_t equivalent = 0;
  for (const std::string& classification : survivor_classifications) {
    if (survivor_is_equivalent_or_unobservable(classification)) ++equivalent;
  }
  decision.equivalent_survivors = equivalent;

  const bool scope_bad = scope_lines > policy.max_changed_lines;
  const bool equiv_bad = equivalent > 0;
  decision.trigger = scope_bad && equiv_bad
                         ? ShrinkTrigger::Both
                         : (scope_bad ? ShrinkTrigger::ScopeExceeded
                                      : (equiv_bad ? ShrinkTrigger::EquivalentSurvivors
                                                   : ShrinkTrigger::None));
  if (!scope_bad && !equiv_bad) return decision;
  if (next_attempt == 0 || next_attempt > policy.max_retries) return decision;

  const uint32_t base =
      current_hole_cap == 0 ? policy.initial_hole_cap_tokens : current_hole_cap;
  /* An out-of-range parent is clamped to the floor first: the floor is the
   * documented minimum cap, and every retry stays at or below the effective
   * parent from then on. */
  const uint32_t effective_base = std::max(policy.min_hole_cap_tokens, base);
  decision.previous_hole_cap = effective_base;
  uint32_t halved = effective_base / 2;
  /* A cap of 1 would otherwise stay at 1 on every retry: never grow, and
   * prefer a strict decrease whenever the floor still allows one. */
  if (halved >= effective_base && effective_base > policy.min_hole_cap_tokens) {
    halved = effective_base - 1;
  }
  uint32_t next_cap = std::max(policy.min_hole_cap_tokens, halved);
  if (next_cap > effective_base) next_cap = effective_base; /* monotone non-increase */
  decision.new_hole_cap = next_cap;
  decision.new_line_cap =
      std::max(policy.min_changed_lines, scope_lines / 2);
  decision.retry = true;

  std::ostringstream reason;
  reason << "RETRY_SHRINK";
  if (scope_bad) {
    reason << ":scope=" << scope_lines << ">" << policy.max_changed_lines;
  }
  if (equiv_bad) {
    reason << ":equiv=" << equivalent;
  }
  reason << ":attempt=" << next_attempt << ":new_hole_cap=" << next_cap;
  decision.reason = reason.str();
  return decision;
}

bool parse_shrink_retry(std::string_view reason, ShrinkRetryState* out) noexcept {
  if (out == nullptr) return false;
  constexpr std::string_view kTag = "RETRY_SHRINK";
  const std::size_t tag = reason.find(kTag);
  if (tag == std::string_view::npos) return false;
  const std::string_view tail = reason.substr(tag + kTag.size());

  const auto parse_field = [&tail](std::string_view key, uint32_t* value) {
    const std::size_t at = tail.find(key);
    if (at == std::string_view::npos) return false;
    std::size_t i = at + key.size();
    uint64_t parsed = 0;
    bool any_digit = false;
    while (i < tail.size() && tail[i] >= '0' && tail[i] <= '9') {
      any_digit = true;
      parsed = parsed * 10u + static_cast<uint64_t>(tail[i] - '0');
      if (parsed > 0xffffffffull) parsed = 0xffffffffull;
      ++i;
    }
    if (!any_digit) return false;
    *value = static_cast<uint32_t>(parsed);
    return true;
  };

  ShrinkRetryState state;
  const bool has_attempt = parse_field("attempt=", &state.attempt);
  const bool has_cap = parse_field("new_hole_cap=", &state.hole_cap_tokens);
  if (!has_attempt && !has_cap) return false;
  *out = state;
  return true;
}

}  // namespace cyber::iso
