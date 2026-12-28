#pragma once
// Plan 31 · Layer 3 · AdaptiveGranularityEngine (inverse-capability decomposition).
//
// The engine maps a ModelIsoProfile + TaskComplexityVector to a deterministic
// DispatchContract. Lower credible capability C_lcb yields *tighter* AST holes,
// deeper decomposition, more scaffolding/few-shot recipes, wider test-time
// compute and more frequent verification. The mapping is monotone: lowering
// capability never relaxes an invariant.
//
// Sibling-owned headers are optional so this file (and its test) compiles
// standalone. When they are absent a minimal, field-compatible fallback is
// defined in a detail namespace.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#if __has_include("cyber/model_iso_profile.hpp")
#include "cyber/model_iso_profile.hpp"
#define CYBER_ISO_HAVE_MODEL_ISO_PROFILE 1
#else
#define CYBER_ISO_HAVE_MODEL_ISO_PROFILE 0
#endif

#if __has_include("cyber/cognitive_core.hpp")
#include "cyber/cognitive_core.hpp"
#define CYBER_ISO_HAVE_COGNITIVE_CORE 1
#else
#define CYBER_ISO_HAVE_COGNITIVE_CORE 0
#endif

namespace cyber::iso {

#if !CYBER_ISO_HAVE_MODEL_ISO_PROFILE
// The fallback lives in a named detail namespace (not an anonymous one): the
// engine's public member functions take these types as parameters, and
// anonymous-namespace types would give them internal linkage, making the
// header/implementation pair unlinkable across translation units.
namespace detail_fallback {

// Minimal stand-in matching include/cyber/model_iso_profile.hpp (Plan 31 §A.2).
struct BetaPosterior {
  double alpha = 1.0;
  double beta  = 1.0;

  void update(bool success) noexcept {
    if (success) alpha += 1.0;
    else         beta  += 1.0;
  }
  double mean() const noexcept { return alpha / (alpha + beta); }
  double stddev() const noexcept {
    const double s = alpha + beta;
    return std::sqrt((alpha * beta) / (s * s * (s + 1.0)));
  }
  double lcb(double z = 1.645) const noexcept {
    return std::clamp(mean() - z * stddev(), 0.0, 1.0);
  }
  uint64_t trials() const noexcept {
    return static_cast<uint64_t>(std::max(0.0, (alpha + beta) - 2.0));
  }
};

struct ModelIsoProfile {
  std::string provider;
  std::string model;

  uint64_t nominal_window_tokens   = 8192;
  uint64_t effective_context_cliff = 0;  // 0 => NODATA:uncalibrated
  uint32_t calibrated_hole_cap_tok = 0;

  bool                     supports_reasoning_effort = false;
  std::vector<std::string> allowed_efforts;

  BetaPosterior ast_patch_accuracy{};
  BetaPosterior tool_ir_compliance{};
  BetaPosterior first_try_compile{};
  BetaPosterior non_hallucination{};
  BetaPosterior diff_anchor_accuracy{};

  double mean_reasoning_overhead_ratio = 0.0;

  double capability_lcb() const noexcept {
    return 0.30 * ast_patch_accuracy.lcb() +
           0.25 * tool_ir_compliance.lcb() +
           0.20 * first_try_compile.lcb() +
           0.15 * non_hallucination.lcb() +
           0.10 * diff_anchor_accuracy.lcb();
  }
};

}  // namespace detail_fallback
using detail_fallback::BetaPosterior;
using detail_fallback::ModelIsoProfile;
#endif

#if !CYBER_ISO_HAVE_COGNITIVE_CORE
namespace detail_fallback {

// Minimal stand-in matching include/cyber/cognitive_core.hpp (Plan 31 §A.1).
struct TaskComplexityVector {
  uint32_t target_body_tokens      = 0;
  uint32_t required_context_tokens = 0;
  uint32_t cross_file_edges        = 0;
  uint32_t cfg_branch_depth        = 0;
  uint32_t planning_horizon_steps  = 1;
  uint32_t sheaf_h1_obstructions   = 0;
  double   epistemic_uncertainty   = 0.0;  // [0, 1]
  bool     requires_multi_file     = false;
  bool     requires_tool_loop      = false;
};

}  // namespace detail_fallback
using detail_fallback::TaskComplexityVector;
#endif

// Fraction of the nominal window that stays usable once hot/warm headroom is
// reserved (Brainfog budget).
inline uint64_t brainfog_usable_tokens(uint64_t nominal_window_tokens) noexcept {
  return static_cast<uint64_t>(static_cast<double>(nominal_window_tokens) * 0.80);
}

enum class EditMode : uint8_t {
  AstHoleMicroFill     = 0,
  WholeFunctionRewrite = 1,
  AnchoredBlockPatch   = 2,
  MultiFileChangeset   = 3,
};

enum class ScaffoldTier : uint8_t {
  MicroExplicit     = 0,
  StructuredBounded = 1,
  WideHorizon       = 2,
};

enum class GrammarStrictness : uint8_t {
  HardWireAndMask  = 0,
  StrictSchemaPost = 1,
  BalancedAstGuard = 2,
};

struct DispatchContract {
  std::string provider;
  std::string model;

  double   capability_lcb          = 0.0;
  uint64_t effective_prompt_budget = 0;
  uint32_t max_hole_tokens         = 128;
  uint32_t max_output_tokens       = 2048;

  std::string normalized_effort;

  uint32_t decomposition_depth   = 1;
  uint32_t few_shot_recipe_count = 0;
  uint32_t ttc_candidate_width   = 1;
  uint32_t verify_every_n_holes  = 1;

  EditMode          edit_mode          = EditMode::AstHoleMicroFill;
  ScaffoldTier      scaffold_tier      = ScaffoldTier::MicroExplicit;
  GrammarStrictness grammar_strictness = GrammarStrictness::HardWireAndMask;

  bool inject_symbol_whitelist = true;
  bool enable_chimera_merge    = true;

  // NODATA:<reason> when a requested property cannot be honoured; empty when OK.
  std::string nodata_reason;

  // SHA-256 over the canonical contract fields (excluding this field).
  std::string contract_sha256;
};

// Result of auditing a (lower-capability, higher-capability) contract pair
// against the monotonicity law.
struct MonotonicityReport {
  bool                     ok = true;
  std::vector<std::string> violations;
};

class AdaptiveGranularityEngine {
 public:
  struct Limits {
    uint32_t min_hole_tokens         = 64;
    // Absolute ceiling of the capability curve. It is deliberately as wide as
    // the default per-request output budget: a hole is code the model has to
    // emit, so it can never be wider than what one response can carry. The
    // contract path additionally divides the output budget by the reasoning
    // headroom before it uses it as a hole ceiling.
    uint32_t max_hole_tokens         = 32768;
    uint32_t max_decomposition_depth = 16;
    uint32_t min_output_tokens       = 512;
    uint32_t max_output_tokens       = 32768;
    double   cliff_budget_fraction   = 0.85;
    // First-stage span of the capability curve: at or below this ceiling the
    // legacy T_hole = min + (legacy-max - min) * C^2 is unchanged.
    uint32_t legacy_max_hole_tokens  = 1024;
    // T_out = ceil(headroom * T_hole * (1 + rho_reason)); also the divisor
    // that converts an output budget back into a hole ceiling.
    double   output_headroom_factor  = 1.5;
  };

  AdaptiveGranularityEngine() = default;
  explicit AdaptiveGranularityEngine(Limits limits) : limits_(limits) {}

  DispatchContract compute_contract(const ModelIsoProfile& profile,
                                    const TaskComplexityVector& task) const;

  // Capability curve over a ceiling:
  //
  //   T_hole(C, ceiling) =
  //     clamp(floor(min + (legacy-min)*C^2 + max(0, ceiling-legacy)*C^4),
  //           min, max(min, ceiling))
  //
  // The first two terms are the legacy quadratic exactly; the C^4 term is the
  // additional span a large task/window unlocks, doubly discounted because it
  // is only safe when the capability LCB itself is high. Non-decreasing in C
  // (the monotonicity law) and in ceiling. The one-argument overload uses
  // limits().max_hole_tokens as the ceiling.
  uint32_t target_hole_tokens(double capability_lcb) const noexcept;
  uint32_t target_hole_tokens(double capability_lcb, uint32_t ceiling_tokens) const noexcept;

  // The largest hole the declared profile/task fields justify:
  //
  //   min(max_hole_tokens, task body, output budget / headroom,
  //       (window - prompt budget) / headroom)
  //
  // with the legacy ceiling kept when the body is unmeasured (0 is NODATA, not
  // "unbounded") and min_hole as the floor. The output budget is the declared
  // limits().max_output_tokens; the window term guarantees prompt + generated
  // output fits the nominal window.
  uint32_t hole_ceiling_tokens(const ModelIsoProfile& profile,
                              const TaskComplexityVector& task) const noexcept;

  // B_ctx(m) = min(brainfog_usable_tokens(W_nom), cliff_fraction * W_eff).
  uint64_t effective_prompt_budget(const ModelIsoProfile& profile) const noexcept;

  const Limits& limits() const noexcept { return limits_; }

 private:
  Limits limits_{};
};

// Checks that `weaker` (lower capability) is at least as tight as `stronger`
// on every invariant: holes no wider, decomposition no shallower, scaffolding /
// few-shot / TTC no smaller, verification no rarer, grammar no looser.
MonotonicityReport monotonicity_violations(const DispatchContract& weaker,
                                           const DispatchContract& stronger);

// Convenience wrapper matching Plan 31 §A.2.
inline DispatchContract compute_dispatch_contract(const ModelIsoProfile& profile,
                                                  const TaskComplexityVector& task) {
  return AdaptiveGranularityEngine{}.compute_contract(profile, task);
}

/* ============================================================================
 * Bounded shrink-and-retry policy for a P5 mutation refusal
 * ============================================================================
 *
 * A candidate that rewrites a large region can be structurally unsealable: the
 * diff-scoped mutant set contains survivors that are equivalent or contract-
 * unobservable, so no honest test can kill them. The policy below does NOT
 * touch the mutation bar, the honesty floors or the verifier. It only asks the
 * next P4 synthesis for a SMALLER diff:
 *
 *   - trigger: the mutation scope (changed lines) exceeds `max_changed_lines`
 *     OR a survivor is classified equivalent/unobservable;
 *   - the hole cap is HALVED, floored at `min_hole_cap_tokens`, and is never
 *     allowed to grow (a retry with a larger cap is not representable);
 *   - at most `max_retries` retries; each carries a typed ledger reason
 *     `RETRY_SHRINK:scope=<n>>cap:attempt=<k>:new_hole_cap=<t>` (the `equiv=`
 *     field replaces `scope=` when only equivalent survivors triggered it).
 *
 * `parse_shrink_retry` reads that typed reason back from the previous cycle's
 * seal-repair context, so the reduced cap survives the cycle boundary without
 * a new threshold field anywhere.
 */
struct ShrinkPolicy {
  uint32_t max_changed_lines      = 20;  /* trigger when the scope exceeds it */
  uint32_t max_retries           = 3;   /* bounded attempts after the refusal */
  uint32_t initial_hole_cap_tokens = 256; /* cap of the first retry's parent */
  uint32_t min_hole_cap_tokens    = 64;  /* floor: never shrink below it */
  uint32_t min_changed_lines     = 8;   /* floor for the diff-line target */
};

enum class ShrinkTrigger : uint8_t {
  None = 0,
  ScopeExceeded,
  EquivalentSurvivors,
  Both,
};

const char* to_string(ShrinkTrigger trigger) noexcept;

struct ShrinkDecision {
  bool          retry = false;
  ShrinkTrigger trigger = ShrinkTrigger::None;
  uint32_t      attempt = 0;             /* 1-based retry this decision requests */
  uint32_t      scope_lines = 0;         /* changed lines seen by the gate */
  uint32_t      equivalent_survivors = 0;
  uint32_t      previous_hole_cap = 0;
  uint32_t      new_hole_cap = 0;        /* always <= previous_hole_cap */
  uint32_t      new_line_cap = 0;        /* target diff size for the directive */
  std::string   reason;                 /* typed RETRY_SHRINK:... ledger reason */
};

/* True for the mutator labels that mean "no honest test can distinguish this
 * mutant": anything naming EQUIVALENT (proven or suspected) or UNOBSERVABLE. */
bool survivor_is_equivalent_or_unobservable(std::string_view classification) noexcept;

/* Pure policy. Returns retry == false when the scope is in bounds and no
 * survivor is equivalent/unobservable, or when the retry bound is exhausted.
 * `next_attempt` is 1-based. `current_hole_cap` is the cap of the attempt that
 * just failed (0 means "use policy.initial_hole_cap_tokens"). */
ShrinkDecision plan_shrink_retry(const ShrinkPolicy& policy,
                                 uint32_t scope_lines,
                                 uint32_t next_attempt,
                                 uint32_t current_hole_cap,
                                 const std::vector<std::string>& survivor_classifications);

/* The retry state carried by a prior `RETRY_SHRINK:...` ledger reason. */
struct ShrinkRetryState {
  uint32_t attempt = 0;
  uint32_t hole_cap_tokens = 0;
};

/* Parses the RETRY_SHRINK fields out of a prior seal-repair reason. Returns
 * false when the reason carries no RETRY_SHRINK tag or no numeric field. */
bool parse_shrink_retry(std::string_view reason, ShrinkRetryState* out) noexcept;

/* The explicit P4 directive that accompanies a reduced hole cap. */
inline constexpr std::string_view kShrinkDirective =
    "make the minimal change that satisfies the goal; do not rewrite surrounding functions";

}  // namespace cyber::iso
