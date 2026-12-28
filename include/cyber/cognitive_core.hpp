#pragma once

/*
 * cyber::iso::CognitiveCore - Plan 31 Layer 1 (P31-L10.1, REQ-31-23).
 *
 * The harness-owned neuro-symbolic planner: it reasons *before*, *around* and
 * *without* an LLM. `analyze_and_plan()` is a pure, deterministic function of
 * (scope, complexity, baseline source, goal text, prior diagnostics, hooks,
 * allow_llm_dispatch). It tries, in strict order:
 *
 *   1. sheaf H^1 blocker probe        -> ProbeFirst (witness needed first)
 *   2. compiled micro-skill match    -> ZeroLlmSkill      (0 LLM tokens)
 *   3. e-graph equality saturation   -> ZeroLlmEGraph     (0 LLM tokens)
 *   4. structural include repair     -> ZeroLlmStructural (0 LLM tokens)
 *   5. high epistemic uncertainty    -> ProbeFirst
 *   6. Rung-3 typed refusal          -> NoDataBlocked NODATA:rung3-*
 *   7. irreducible hole             -> LlmLeafBounded
 *
 * Invariants:
 *   - Never fabricate an edit. A path that claims a patch carries a real
 *     `zero_llm_patch_ir`; a path that cannot solve carries a typed
 *     `NODATA:<reason>` instead of a guessed patch.
 *   - Determinism: identical inputs produce identical decisions and identical
 *     `decision_sha256` (no unordered iteration, no clock, no allocation
 *     addresses in the digest).
 *   - The three heavy engines are injected as pure function-pointer hooks, so
 *     this translation unit stays independent of EGraphArena, the procedural
 *     skill registry, the causal engine and the workspace symbol resolver.
 *     A null hook is a typed absence, not a silent pass.
 *   - `precheck_candidate()` is the cheap producer-side screen: JTMS nogoods
 *     plus member calls against the grounded ScopeSymbolTable whitelist (with
 *     a common std:: allowlist). It never grades its own output; the P5
 *     verifier remains the judge.
 */

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::iso {

/* Deterministic solve path chosen by the CognitiveCore. */
enum class SolvePath : std::uint8_t {
  ZeroLlmSkill      = 0, /* solved by a compiled C++23 micro-skill (U26) */
  ZeroLlmEGraph     = 1, /* solved and proved via EGraphArena saturation (U03) */
  ZeroLlmStructural = 2, /* solved by deterministic AST/include/scope repair */
  LlmLeafBounded    = 3, /* irreducible synthesis hole -> AdaptiveGranularityEngine */
  ProbeFirst        = 4, /* epistemic uncertainty too high -> run a probe first */
  NoDataBlocked     = 5, /* typed refusal: H^1 contradiction or missing oracle */
};

/* Stable name for receipts and diagnostics ("ZeroLlmSkill", ...). */
const char* to_string(SolvePath path) noexcept;

/* Grounded symbol table: everything legally visible in the target scope. */
struct ScopeSymbolTable {
  std::string              target_file;
  std::string              target_symbol;
  std::vector<std::string> legal_identifiers;   /* locals, params, members, free funcs */
  std::vector<std::string> legal_headers;       /* workspace-verified includes */
  std::vector<std::string> immutable_contracts; /* signatures / ABI invariants */
  std::string              scope_sha256;

  bool contains_identifier(std::string_view id) const noexcept {
    for (const auto& s : legal_identifiers) {
      if (std::string_view(s) == id) return true;
    }
    return false;
  }
};

/* The measured shape of the hole, not the model's guess about it. */
struct TaskComplexityVector {
  std::uint32_t target_body_tokens      = 0;
  std::uint32_t required_context_tokens = 0;
  std::uint32_t cross_file_edges        = 0;
  std::uint32_t cfg_branch_depth        = 0;
  std::uint32_t planning_horizon_steps  = 1;
  std::uint32_t sheaf_h1_obstructions   = 0;
  double        epistemic_uncertainty   = 0.0; /* [0,1] from MetaGNN + BetaBelief variance */
  bool          requires_multi_file     = false;
  bool          requires_tool_loop      = false;
};

/* One planning decision, receipt-shaped (decision_sha256 binds every field). */
struct CognitiveDecision {
  SolvePath                  path = SolvePath::NoDataBlocked;
  TaskComplexityVector       complexity{};
  ScopeSymbolTable           scope_symbols{};
  std::string                causal_root_symbol;
  std::vector<std::string>   jtms_invariants; /* active constraints */
  std::vector<std::string>   jtms_nogoods;    /* banned prior failure patterns */
  std::optional<std::string> zero_llm_patch_ir; /* set iff path is ZeroLlm* */
  std::string                matched_skill_id;
  std::string                nodata_reason; /* empty unless NoDataBlocked/ProbeFirst */
  std::string                decision_sha256;
};

/* Producer-side screen of a candidate before a compiler or judge is spent. */
struct PrecheckVerdict {
  bool                     ok = false;
  std::vector<std::string> hallucinated_symbols;
  std::vector<std::string> violated_nogoods;
  std::string              diagnostic;
};

/* Canonical SHA-256 over a decision's fields (length-prefixed serialization). */
std::string digest_decision(const CognitiveDecision& decision);

class CognitiveCore {
 public:
  /*
   * Pure callbacks bound by the integration layer to CYBUSC01, EGraphArena,
   * ProceduralSkillRegistry, the workspace symbol resolver and the causal
   * engine. Each returns `nullopt` when it cannot solve; a null pointer is a
   * typed absence (the path is simply unavailable), never a silent success.
   */
  struct Hooks {
    std::optional<std::string> (*try_skill_match)(std::string_view diag_class,
                                                 std::string_view baseline,
                                                 std::string* skill_id_out) = nullptr;
    std::optional<std::string> (*try_egraph_rewrite)(std::string_view baseline,
                                                    std::string_view goal) = nullptr;
    std::optional<std::string> (*try_include_resolve)(std::string_view missing_sym) = nullptr;
  };

  CognitiveCore() = default;
  explicit CognitiveCore(Hooks hooks) : hooks_(hooks) {}

  CognitiveDecision analyze_and_plan(const ScopeSymbolTable& scope,
                                     const TaskComplexityVector& cx,
                                     std::string_view baseline_source,
                                     std::string_view goal_text,
                                     std::string_view prior_diag,
                                     bool allow_llm_dispatch) const;

  PrecheckVerdict precheck_candidate(const CognitiveDecision& plan,
                                     std::string_view candidate_code) const;

 private:
  Hooks hooks_{};
};

}  // namespace cyber::iso
