/*
 * cyber::iso::CognitiveCore - Plan 31 Layer 1 (P31-L10.1, REQ-31-23).
 *
 * Pure deterministic C++23. No LLM, no network, no filesystem, no clock: the
 * solve-path ordering and the decision digest are functions of the arguments
 * and the injected hook pointers alone.
 */

#include "cyber/cognitive_core.hpp"

#include "cyber/core.hpp"

#include <cctype>
#include <cstddef>
#include <string>
#include <unordered_set>

namespace cyber::iso {

const char* to_string(SolvePath path) noexcept {
  switch (path) {
    case SolvePath::ZeroLlmSkill:      return "ZeroLlmSkill";
    case SolvePath::ZeroLlmEGraph:     return "ZeroLlmEGraph";
    case SolvePath::ZeroLlmStructural: return "ZeroLlmStructural";
    case SolvePath::LlmLeafBounded:    return "LlmLeafBounded";
    case SolvePath::ProbeFirst:        return "ProbeFirst";
    case SolvePath::NoDataBlocked:     return "NoDataBlocked";
  }
  return "NoDataBlocked";
}

namespace {

bool is_ident_start(unsigned char c) noexcept {
  return std::isalpha(c) != 0 || c == '_';
}

bool is_ident_char(unsigned char c) noexcept {
  return std::isalnum(c) != 0 || c == '_';
}

/* Extracts `x.foo(...)` / `p->foo(...)` callee names (not free calls). */
std::vector<std::string> extract_member_calls(std::string_view code) {
  std::vector<std::string> out;
  const std::size_t n = code.size();
  for (std::size_t i = 0; i + 2 < n; ++i) {
    const bool is_dot = (code[i] == '.');
    const bool is_arrow = (code[i] == '-' && code[i + 1] == '>');
    if (!is_dot && !is_arrow) continue;
    std::size_t j = is_arrow ? i + 2 : i + 1;
    while (j < n && (code[j] == ' ' || code[j] == '\t')) ++j;
    if (j >= n || !is_ident_start(static_cast<unsigned char>(code[j]))) continue;
    std::size_t k = j + 1;
    while (k < n && is_ident_char(static_cast<unsigned char>(code[k]))) ++k;
    if (k < n && code[k] == '(') {
      out.emplace_back(code.substr(j, k - j));
    }
    i = k;
  }
  return out;
}

/* Pulls `foo` out of "error: 'foo' was not declared in this scope". */
std::optional<std::string> extract_undeclared_ident(std::string_view diag) {
  static constexpr std::string_view kNeedle = "was not declared in this scope";
  const std::size_t pos = diag.find(kNeedle);
  if (pos == std::string_view::npos || pos < 4) return std::nullopt;
  const std::size_t q2 = diag.rfind('\'', pos);
  if (q2 == std::string_view::npos || q2 == 0) return std::nullopt;
  const std::size_t q1 = diag.rfind('\'', q2 - 1);
  if (q1 == std::string_view::npos || q2 <= q1 + 1) return std::nullopt;
  return std::string(diag.substr(q1 + 1, q2 - q1 - 1));
}

/* Length-prefixed field serialization: unambiguous, order-fixed, no separators
 * can collide with content. */
void feed(std::string& out, std::string_view tag, std::string_view value) {
  out.append(tag);
  out.push_back('=');
  out.append(std::to_string(value.size()));
  out.push_back(':');
  out.append(value);
  out.push_back('\n');
}

void feed_u32(std::string& out, std::string_view tag, std::uint32_t v) {
  feed(out, tag, std::to_string(v));
}

void feed_bool(std::string& out, std::string_view tag, bool v) {
  feed(out, tag, v ? "1" : "0");
}

}  // namespace

std::string digest_decision(const CognitiveDecision& d) {
  std::string buf;
  const ScopeSymbolTable& s = d.scope_symbols;
  buf.reserve(512 + 32 * (s.legal_identifiers.size() + s.legal_headers.size() +
                         s.immutable_contracts.size() +
                         d.jtms_invariants.size() + d.jtms_nogoods.size()));

  feed(buf, "path", to_string(d.path));
  feed(buf, "target_file", s.target_file);
  feed(buf, "target_symbol", s.target_symbol);
  feed(buf, "scope_sha256", s.scope_sha256);
  for (const auto& v : s.legal_identifiers) feed(buf, "scope.ident", v);
  for (const auto& v : s.legal_headers) feed(buf, "scope.header", v);
  for (const auto& v : s.immutable_contracts) feed(buf, "scope.contract", v);

  feed_u32(buf, "cx.body_tokens", d.complexity.target_body_tokens);
  feed_u32(buf, "cx.context_tokens", d.complexity.required_context_tokens);
  feed_u32(buf, "cx.cross_file_edges", d.complexity.cross_file_edges);
  feed_u32(buf, "cx.cfg_branch_depth", d.complexity.cfg_branch_depth);
  feed_u32(buf, "cx.planning_horizon", d.complexity.planning_horizon_steps);
  feed_u32(buf, "cx.sheaf_h1", d.complexity.sheaf_h1_obstructions);
  feed(buf, "cx.epistemic_uncertainty", std::to_string(d.complexity.epistemic_uncertainty));
  feed_bool(buf, "cx.requires_multi_file", d.complexity.requires_multi_file);
  feed_bool(buf, "cx.requires_tool_loop", d.complexity.requires_tool_loop);

  feed(buf, "causal_root_symbol", d.causal_root_symbol);
  for (const auto& v : d.jtms_invariants) feed(buf, "jtms.invariant", v);
  for (const auto& v : d.jtms_nogoods) feed(buf, "jtms.nogood", v);
  feed(buf, "zero_llm_patch_ir",
       d.zero_llm_patch_ir ? std::string_view(*d.zero_llm_patch_ir) : std::string_view{});
  feed_bool(buf, "zero_llm_patch_ir.present", d.zero_llm_patch_ir.has_value());
  feed(buf, "matched_skill_id", d.matched_skill_id);
  feed(buf, "nodata_reason", d.nodata_reason);

  return cyber::core::sha256_hex(std::string_view(buf));
}

CognitiveDecision CognitiveCore::analyze_and_plan(const ScopeSymbolTable& scope,
                                                  const TaskComplexityVector& cx,
                                                  std::string_view baseline_source,
                                                  std::string_view goal_text,
                                                  std::string_view prior_diag,
                                                  bool allow_llm_dispatch) const {
  CognitiveDecision dec{};
  dec.complexity = cx;
  dec.scope_symbols = scope;

  /* Seals the decision: the digest binds exactly the returned fields. */
  auto finish = [&dec]() -> CognitiveDecision {
    dec.decision_sha256 = digest_decision(dec);
    return dec;
  };

  /* 1. Hard structural blocker: an unresolved sheaf H^1 contradiction demands a
   *    witness/probe before any solver may claim a patch. */
  if (cx.sheaf_h1_obstructions > 0 && cx.epistemic_uncertainty > 0.75) {
    dec.path = SolvePath::ProbeFirst;
    dec.nodata_reason = "PROBE:sheaf-h1-obstruction-needs-witness";
    return finish();
  }

  /* 2. Zero-LLM path A: compiled C++23 procedural micro-skill (U26 / W16). */
  if (hooks_.try_skill_match != nullptr) {
    std::string skill_id;
    if (auto patch = hooks_.try_skill_match(prior_diag, baseline_source, &skill_id)) {
      dec.path = SolvePath::ZeroLlmSkill;
      dec.matched_skill_id = std::move(skill_id);
      dec.zero_llm_patch_ir = std::move(*patch);
      return finish();
    }
  }

  /* 3. Zero-LLM path B: EGraphArena + Z3 equational rewrite (U03). */
  if (hooks_.try_egraph_rewrite != nullptr) {
    if (auto patch = hooks_.try_egraph_rewrite(baseline_source, goal_text)) {
      dec.path = SolvePath::ZeroLlmEGraph;
      dec.zero_llm_patch_ir = std::move(*patch);
      return finish();
    }
  }

  /* 4. Zero-LLM path C: deterministic missing-include structural repair. */
  if (hooks_.try_include_resolve != nullptr && !prior_diag.empty()) {
    if (auto sym = extract_undeclared_ident(prior_diag)) {
      if (auto hdr = hooks_.try_include_resolve(*sym)) {
        dec.path = SolvePath::ZeroLlmStructural;
        dec.zero_llm_patch_ir = "#include \"" + *hdr + "\"\n";
        return finish();
      }
    }
  }

  /* 5. High epistemic uncertainty: probe before spending tokens. */
  if (cx.epistemic_uncertainty > 0.85) {
    dec.path = SolvePath::ProbeFirst;
    dec.nodata_reason = "PROBE:epistemic-uncertainty-above-0.85";
    return finish();
  }

  /* 6. Rung-3 zero-LLM mode: typed absence, never a fabricated edit. */
  if (!allow_llm_dispatch) {
    dec.path = SolvePath::NoDataBlocked;
    dec.nodata_reason = "NODATA:rung3-no-deterministic-skill-match";
    return finish();
  }

  /* 7. Irreducible hole: bounded leaf synthesis. */
  dec.path = SolvePath::LlmLeafBounded;
  return finish();
}

PrecheckVerdict CognitiveCore::precheck_candidate(const CognitiveDecision& plan,
                                                  std::string_view candidate_code) const {
  PrecheckVerdict v{};

  /* JTMS nogoods: banned prior failure patterns as literal substrings. */
  for (const auto& ng : plan.jtms_nogoods) {
    if (!ng.empty() && candidate_code.find(ng) != std::string_view::npos) {
      v.violated_nogoods.push_back(ng);
    }
  }

  /* Member calls against the grounded whitelist, when it is populated. A common
   * std:: allowlist keeps container/string idioms from being flagged. */
  if (!plan.scope_symbols.legal_identifiers.empty()) {
    static const std::unordered_set<std::string_view> kStdCommon = {
        "size", "empty", "push_back", "emplace_back", "begin", "end", "data",
        "c_str", "find", "substr", "clear", "reserve", "resize", "front", "back",
        "value", "has_value", "load", "store", "fetch_add", "count", "insert"};
    for (const auto& m : extract_member_calls(candidate_code)) {
      if (kStdCommon.count(m) != 0) continue;
      if (!plan.scope_symbols.contains_identifier(m)) {
        v.hallucinated_symbols.push_back(m);
      }
    }
  }

  v.ok = v.hallucinated_symbols.empty() && v.violated_nogoods.empty();
  if (!v.ok) {
    /* Name every offender, not just its count: a rejection a caller cannot
     * trace back to a symbol is not actionable. */
    std::string hallucinated;
    for (const auto& s : v.hallucinated_symbols) {
      if (!hallucinated.empty()) hallucinated.push_back(',');
      hallucinated += s;
    }
    std::string nogoods;
    for (const auto& s : v.violated_nogoods) {
      if (!nogoods.empty()) nogoods.push_back(',');
      nogoods += s;
    }
    v.diagnostic = "PRECHECK_REJECTED:hallucinated=" +
                   std::to_string(v.hallucinated_symbols.size()) + "(" + hallucinated +
                   "),nogoods=" + std::to_string(v.violated_nogoods.size()) + "(" + nogoods +
                   ")";
  }
  return v;
}

}  // namespace cyber::iso
