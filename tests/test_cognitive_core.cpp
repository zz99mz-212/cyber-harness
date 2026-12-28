/*
 * Standalone tests for cyber::iso::CognitiveCore (Plan 31 Layer 1, REQ-31-23).
 *
 * Build privately (never in the shared build/):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_cognitive_core.cpp \
 *       src/control/cognitive_core.cpp -Lbuild -lcyber_harness \
 *       -Wl,-rpath,"$PWD/build" -o /tmp/opencode/p31l101_test_cognitive_core
 *   /tmp/opencode/p31l101_test_cognitive_core
 *
 * The shared library supplies cyber::core::sha256_hex; the CognitiveCore
 * translation unit itself is compiled from source by this command.
 */

#include "cyber/cognitive_core.hpp"

#include <cstdio>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
  if (cond) {
    ++g_pass;
  } else {
    ++g_fail;
  }
  std::printf("[%s] %s", cond ? "PASS" : "FAIL", name);
  if (!detail.empty()) std::printf(" (%s)", detail.c_str());
  std::printf("\n");
}

bool starts_with(std::string_view s, std::string_view prefix) {
  return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool is_hex64(const std::string& s) {
  if (s.size() != 64) return false;
  for (char c : s) {
    const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!hex) return false;
  }
  return true;
}

cyber::iso::ScopeSymbolTable scope_with(std::vector<std::string> idents) {
  cyber::iso::ScopeSymbolTable s{};
  s.target_file = "src/control/demo.cpp";
  s.target_symbol = "demo_symbol";
  s.legal_identifiers = std::move(idents);
  s.legal_headers = {"cyber/core.hpp"};
  s.immutable_contracts = {"int demo_symbol(int)"};
  s.scope_sha256 = "deadbeef";
  return s;
}

cyber::iso::TaskComplexityVector simple_cx() {
  cyber::iso::TaskComplexityVector cx{};
  cx.target_body_tokens = 40;
  cx.required_context_tokens = 200;
  cx.planning_horizon_steps = 2;
  cx.epistemic_uncertainty = 0.2;
  return cx;
}

/* ---- hooks ---------------------------------------------------------- */

int g_skill_calls = 0;
int g_egraph_calls = 0;
int g_include_calls = 0;

std::optional<std::string> skill_hit(std::string_view, std::string_view, std::string* id_out) {
  ++g_skill_calls;
  if (id_out != nullptr) *id_out = "skill.fma-fuse.v3";
  return std::string("patch-ir:ReplaceAstHole(fma(a,b,c))");
}

std::optional<std::string> skill_miss(std::string_view, std::string_view, std::string*) {
  ++g_skill_calls;
  return std::nullopt;
}

std::optional<std::string> egraph_hit(std::string_view, std::string_view) {
  ++g_egraph_calls;
  return std::string("patch-ir:ReplaceAstHole(mul-add-equivalent)");
}

std::optional<std::string> egraph_miss(std::string_view, std::string_view) {
  ++g_egraph_calls;
  return std::nullopt;
}

std::optional<std::string> include_hit(std::string_view missing_sym) {
  ++g_include_calls;
  if (missing_sym == "missing_fn") return std::string("cyber/missing.hpp");
  return std::nullopt;
}

/* ---- tests ---------------------------------------------------------- */

void test_promoted_skill_is_zero_llm() {
  g_skill_calls = 0;
  g_egraph_calls = 0;
  cyber::iso::CognitiveCore::Hooks hooks{};
  hooks.try_skill_match = skill_hit;
  hooks.try_egraph_rewrite = egraph_hit;
  const cyber::iso::CognitiveCore core(hooks);
  const auto scope = scope_with({"known_member"});
  const auto cx = simple_cx();

  const auto with_llm = core.analyze_and_plan(scope, cx, "int f(){return 1;}", "fuse fma",
                                             "diag", /*allow_llm_dispatch=*/true);
  check(with_llm.path == cyber::iso::SolvePath::ZeroLlmSkill, "skill path is ZeroLlmSkill");
  check(with_llm.matched_skill_id == "skill.fma-fuse.v3", "skill id promoted",
        with_llm.matched_skill_id);
  check(with_llm.zero_llm_patch_ir.has_value() &&
            *with_llm.zero_llm_patch_ir == "patch-ir:ReplaceAstHole(fma(a,b,c))",
        "skill patch IR is the hook's patch verbatim",
        with_llm.zero_llm_patch_ir.value_or(""));
  check(g_skill_calls == 1 && g_egraph_calls == 0, "egraph not consulted after skill hit");

  /* 0 LLM evidence: the decision is identical whether or not LLM dispatch is
   * allowed, because the zero-LLM path returns before the dispatch boundary. */
  const auto without_llm = core.analyze_and_plan(scope, cx, "int f(){return 1;}", "fuse fma",
                                                "diag", /*allow_llm_dispatch=*/false);
  check(!without_llm.decision_sha256.empty() &&
            without_llm.decision_sha256 == with_llm.decision_sha256,
        "same digest with llm dispatch allowed or forbidden (0 LLM)");
}

void test_skill_declines_then_egraph() {
  g_skill_calls = 0;
  g_egraph_calls = 0;
  cyber::iso::CognitiveCore::Hooks hooks{};
  hooks.try_skill_match = skill_miss;
  hooks.try_egraph_rewrite = egraph_hit;
  const cyber::iso::CognitiveCore core(hooks);
  const auto dec = core.analyze_and_plan(scope_with({}), simple_cx(), "x + x", "2*x", "",
                                        /*allow_llm_dispatch=*/false);
  check(dec.path == cyber::iso::SolvePath::ZeroLlmEGraph, "egraph path after skill miss");
  check(dec.zero_llm_patch_ir.has_value() &&
            *dec.zero_llm_patch_ir == "patch-ir:ReplaceAstHole(mul-add-equivalent)",
        "egraph patch IR is the hook's patch verbatim", dec.zero_llm_patch_ir.value_or(""));
  check(g_skill_calls == 1 && g_egraph_calls == 1, "hooks consulted in order");
}

void test_structural_include_repair() {
  g_include_calls = 0;
  cyber::iso::CognitiveCore::Hooks hooks{};
  hooks.try_include_resolve = include_hit;
  const cyber::iso::CognitiveCore core(hooks);
  const auto dec = core.analyze_and_plan(scope_with({}), simple_cx(), "", "",
                                        "error: 'missing_fn' was not declared in this scope",
                                        /*allow_llm_dispatch=*/false);
  check(dec.path == cyber::iso::SolvePath::ZeroLlmStructural, "structural include path");
  check(dec.zero_llm_patch_ir.has_value() &&
            *dec.zero_llm_patch_ir == "#include \"cyber/missing.hpp\"\n",
        "include patch IR", dec.zero_llm_patch_ir.value_or(""));
  check(g_include_calls == 1, "include resolver consulted once");
}

void test_no_hooks_rung3_is_typed_nodata() {
  const cyber::iso::CognitiveCore core{};
  const auto dec = core.analyze_and_plan(scope_with({}), simple_cx(), "", "", "",
                                        /*allow_llm_dispatch=*/false);
  check(dec.path == cyber::iso::SolvePath::NoDataBlocked, "rung3 is NoDataBlocked");
  check(starts_with(dec.nodata_reason, "NODATA:rung3-"), "rung3 typed reason",
        dec.nodata_reason);
  check(!dec.zero_llm_patch_ir.has_value(), "rung3 never fabricates a patch");
  check(dec.matched_skill_id.empty(), "rung3 has no skill id");
}

void test_no_hooks_with_dispatch_is_leaf() {
  const cyber::iso::CognitiveCore core{};
  const auto dec = core.analyze_and_plan(scope_with({}), simple_cx(), "", "", "",
                                        /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::LlmLeafBounded, "dispatch allowed -> leaf");
  check(dec.nodata_reason.empty(), "leaf carries no nodata reason");
}

void test_sheaf_h1_probe_first() {
  cyber::iso::TaskComplexityVector cx = simple_cx();
  cx.sheaf_h1_obstructions = 2;
  cx.epistemic_uncertainty = 0.9;
  const cyber::iso::CognitiveCore core{};
  const auto dec = core.analyze_and_plan(scope_with({}), cx, "", "", "",
                                        /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::ProbeFirst, "sheaf H1 -> ProbeFirst");
  check(starts_with(dec.nodata_reason, "PROBE:sheaf-h1"), "sheaf probe reason",
        dec.nodata_reason);
}

void test_high_uncertainty_probe() {
  cyber::iso::TaskComplexityVector cx = simple_cx();
  cx.epistemic_uncertainty = 0.9;
  const cyber::iso::CognitiveCore core{};
  const auto dec = core.analyze_and_plan(scope_with({}), cx, "", "", "",
                                        /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::ProbeFirst, "uncertainty -> ProbeFirst");
  check(starts_with(dec.nodata_reason, "PROBE:epistemic"), "uncertainty probe reason",
        dec.nodata_reason);
}

void test_hallucinated_member_rejected() {
  cyber::iso::CognitiveDecision plan{};
  plan.scope_symbols = scope_with({"known_member"});
  const cyber::iso::CognitiveCore core{};
  const auto v = core.precheck_candidate(plan, "obj.known_member(); obj.invented_member();");
  check(!v.ok, "hallucinated member rejected");
  check(v.hallucinated_symbols.size() == 1 &&
            v.hallucinated_symbols[0] == "invented_member",
        "exact hallucinated symbol reported");
  check(starts_with(v.diagnostic, "PRECHECK_REJECTED:"), "rejection diagnostic", v.diagnostic);
  check(v.diagnostic.find("invented_member") != std::string::npos,
        "rejection diagnostic names the hallucinated symbol", v.diagnostic);
}

void test_legal_member_passes() {
  cyber::iso::CognitiveDecision plan{};
  plan.scope_symbols = scope_with({"known_member"});
  const cyber::iso::CognitiveCore core{};
  const auto v = core.precheck_candidate(
      plan, "obj.known_member(); v.push_back(1); v.size();");
  check(v.ok, "legal member + std allowlist pass", v.diagnostic);
  check(v.hallucinated_symbols.empty(), "no false hallucination");
}

void test_nogood_violation() {
  cyber::iso::CognitiveDecision plan{};
  plan.scope_symbols = scope_with({"known_member"});
  plan.jtms_nogoods = {"raw_new"};
  const cyber::iso::CognitiveCore core{};
  const auto v = core.precheck_candidate(plan, "auto p = raw_new(); p.known_member();");
  check(!v.ok, "nogood rejected");
  check(v.violated_nogoods.size() == 1 && v.violated_nogoods[0] == "raw_new",
        "exact nogood reported");
  check(v.diagnostic.find("raw_new") != std::string::npos,
        "rejection diagnostic names the violated nogood", v.diagnostic);
}

void test_empty_whitelist_skips_member_check() {
  cyber::iso::CognitiveDecision plan{};
  const cyber::iso::CognitiveCore core{};
  const auto v = core.precheck_candidate(plan, "anything.goes();");
  check(v.ok, "empty whitelist means no member screen (typed absence)");
}

void test_deterministic_digest() {
  const cyber::iso::CognitiveCore core{};
  const auto scope = scope_with({"alpha", "beta"});
  const auto cx = simple_cx();
  const auto d1 = core.analyze_and_plan(scope, cx, "src", "goal", "diag",
                                       /*allow_llm_dispatch=*/false);
  const auto d2 = core.analyze_and_plan(scope, cx, "src", "goal", "diag",
                                       /*allow_llm_dispatch=*/false);
  check(d1.decision_sha256 == d2.decision_sha256, "same inputs -> same SHA twice",
        d1.decision_sha256);
  check(is_hex64(d1.decision_sha256), "digest is 64 lowercase hex chars");
  check(d1.decision_sha256 == cyber::iso::digest_decision(d1),
        "digest_decision matches the decision field");
}

void test_digest_is_not_constant() {
  cyber::iso::CognitiveDecision a{};
  a.path = cyber::iso::SolvePath::ZeroLlmSkill;
  cyber::iso::CognitiveDecision b{};
  b.path = cyber::iso::SolvePath::NoDataBlocked;
  check(cyber::iso::digest_decision(a) != cyber::iso::digest_decision(b),
        "digest changes with the decision");
}

void test_scope_identifier_lookup() {
  const auto scope = scope_with({"alpha"});
  check(scope.contains_identifier("alpha"), "contains_identifier hit");
  check(!scope.contains_identifier("beta"), "contains_identifier miss");
}

/* ---- Plan 31 Layer 1, Test 1: zero-LLM ordering, Rung-3 differential,
 *      precheck and probe-first ---------------------------------------- */

/* The fake proposer stands in for the ProviderPool at the LLM-dispatch
 * boundary. CognitiveCore is pure and never dispatches by itself; the caller
 * in production only invokes the proposer for LlmLeafBounded. Counting the
 * calls proves the Rung-3 decision never reaches that boundary. */
struct CountingProposer {
  int calls = 0;

  std::optional<std::string> dispatch(const cyber::iso::CognitiveDecision& d) {
    if (d.path != cyber::iso::SolvePath::LlmLeafBounded) return std::nullopt;
    ++calls;
    return std::string("llm:leaf-patch");
  }
};

void test_zero_llm_priority_order() {
  cyber::iso::CognitiveCore::Hooks hooks{};
  hooks.try_skill_match = skill_hit;
  hooks.try_egraph_rewrite = egraph_hit;
  hooks.try_include_resolve = include_hit;
  const cyber::iso::CognitiveCore core(hooks);
  const auto scope = scope_with({});
  const auto cx = simple_cx();
  const std::string diag = "error: 'missing_fn' was not declared in this scope";

  /* All three hooks would succeed: documented order is skill > egraph >
   * structural, so only the skill is consulted. */
  g_skill_calls = g_egraph_calls = g_include_calls = 0;
  auto dec = core.analyze_and_plan(scope, cx, "int f(){return 1;}", "fuse fma", diag,
                                  /*allow_llm_dispatch=*/false);
  check(dec.path == cyber::iso::SolvePath::ZeroLlmSkill, "priority: skill wins when all hit");
  check(g_skill_calls == 1 && g_egraph_calls == 0 && g_include_calls == 0,
        "priority: egraph/structural not consulted after skill hit");

  /* Skill declines: egraph must win over structural. */
  g_skill_calls = g_egraph_calls = g_include_calls = 0;
  hooks.try_skill_match = skill_miss;
  const cyber::iso::CognitiveCore core_eg(hooks);
  dec = core_eg.analyze_and_plan(scope, cx, "x + x", "2*x", diag,
                                /*allow_llm_dispatch=*/false);
  check(dec.path == cyber::iso::SolvePath::ZeroLlmEGraph,
        "priority: egraph wins when skill declines");
  check(g_skill_calls == 1 && g_egraph_calls == 1 && g_include_calls == 0,
        "priority: structural not consulted after egraph hit");

  /* Skill and egraph decline: structural is last. */
  g_skill_calls = g_egraph_calls = g_include_calls = 0;
  hooks.try_egraph_rewrite = egraph_miss;
  const cyber::iso::CognitiveCore core_st(hooks);
  dec = core_st.analyze_and_plan(scope, cx, "x + x", "2*x", diag,
                                /*allow_llm_dispatch=*/false);
  check(dec.path == cyber::iso::SolvePath::ZeroLlmStructural,
        "priority: structural is the last zero-LLM fallback");
  check(dec.zero_llm_patch_ir.has_value() &&
            *dec.zero_llm_patch_ir == "#include \"cyber/missing.hpp\"\n",
        "priority: structural patch is exact", dec.zero_llm_patch_ir.value_or(""));
  check(g_skill_calls == 1 && g_egraph_calls == 1 && g_include_calls == 1,
        "priority: each earlier hook consulted exactly once");

  /* Deterministic solvers outrank the high-uncertainty probe (documented
   * order), while the probe outranks every LLM path. */
  cyber::iso::TaskComplexityVector uncertain = cx;
  uncertain.epistemic_uncertainty = 0.9;
  g_skill_calls = g_egraph_calls = g_include_calls = 0;
  cyber::iso::CognitiveCore::Hooks all_hit{};
  all_hit.try_skill_match = skill_hit;
  all_hit.try_egraph_rewrite = egraph_hit;
  all_hit.try_include_resolve = include_hit;
  const cyber::iso::CognitiveCore core_all(all_hit);
  dec = core_all.analyze_and_plan(scope, uncertain, "src", "goal", diag,
                                 /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::ZeroLlmSkill,
        "priority: zero-LLM skill outranks the >0.85 probe");
}

void test_rung3_differential_zero_llm_calls() {
  CountingProposer proposer;
  cyber::iso::CognitiveCore::Hooks hooks{};
  hooks.try_skill_match = skill_miss;
  hooks.try_egraph_rewrite = egraph_miss;
  const cyber::iso::CognitiveCore core(hooks);
  const auto scope = scope_with({});
  const auto cx = simple_cx();

  /* Rung 3 (allow_llm_dispatch=false): typed refusal, never a leaf. */
  g_skill_calls = g_egraph_calls = 0;
  const auto rung3 = core.analyze_and_plan(scope, cx, "int f(){}", "goal", "",
                                          /*allow_llm_dispatch=*/false);
  check(rung3.path == cyber::iso::SolvePath::NoDataBlocked, "rung3: NoDataBlocked");
  check(rung3.nodata_reason == "NODATA:rung3-no-deterministic-skill-match",
        "rung3: exact typed reason", rung3.nodata_reason);
  check(rung3.path != cyber::iso::SolvePath::LlmLeafBounded,
        "rung3: NEVER LlmLeafBounded");
  check(!rung3.zero_llm_patch_ir.has_value(), "rung3: no fabricated patch");
  check(rung3.matched_skill_id.empty(), "rung3: no skill id");
  const auto rung3_dispatch = proposer.dispatch(rung3);
  check(!rung3_dispatch.has_value(), "rung3: proposer returns no patch");
  check(proposer.calls == 0, "rung3: ProviderPool/fake proposer received 0 calls");
  check(is_hex64(rung3.decision_sha256), "rung3: decision is receipt-sealed");

  /* Same task with dispatch allowed: the irreducible hole is a bounded leaf. */
  const auto rung4 = core.analyze_and_plan(scope, cx, "int f(){}", "goal", "",
                                          /*allow_llm_dispatch=*/true);
  check(rung4.path == cyber::iso::SolvePath::LlmLeafBounded,
        "dispatch allowed: LlmLeafBounded");
  const auto rung4_dispatch = proposer.dispatch(rung4);
  check(rung4_dispatch.has_value(), "dispatch allowed: proposer is invoked");
  check(proposer.calls == 1, "dispatch allowed: exactly one proposer call");
  check(rung3.decision_sha256 != rung4.decision_sha256,
        "rung3 and rung4 decisions are distinct");
}

void test_probe_first_boundaries_and_priority() {
  CountingProposer proposer;
  const cyber::iso::CognitiveCore core{};
  const auto scope = scope_with({});

  /* Strict > 0.85: exactly 0.85 does not probe, 0.86 does. */
  auto cx = simple_cx();
  cx.epistemic_uncertainty = 0.85;
  auto dec = core.analyze_and_plan(scope, cx, "", "", "", /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::LlmLeafBounded,
        "probe: 0.85 is not > 0.85 (no probe)");

  cx.epistemic_uncertainty = 0.86;
  dec = core.analyze_and_plan(scope, cx, "", "", "", /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::ProbeFirst, "probe: >0.85 selects ProbeFirst");
  check(dec.nodata_reason == "PROBE:epistemic-uncertainty-above-0.85",
        "probe: exact uncertainty reason", dec.nodata_reason);
  check(!proposer.dispatch(dec).has_value() && proposer.calls == 0,
        "probe: precedes every LLM dispatch");

  /* Strict > 0.75 for the sheaf-H^1 blocker: 0.75 falls through, 0.76 probes. */
  cx = simple_cx();
  cx.sheaf_h1_obstructions = 1;
  cx.epistemic_uncertainty = 0.75;
  dec = core.analyze_and_plan(scope, cx, "", "", "", /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::LlmLeafBounded,
        "probe: H1 at 0.75 does not probe");

  cx.epistemic_uncertainty = 0.76;
  dec = core.analyze_and_plan(scope, cx, "", "", "", /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::ProbeFirst,
        "probe: H1 with >0.75 selects ProbeFirst");
  check(dec.nodata_reason == "PROBE:sheaf-h1-obstruction-needs-witness",
        "probe: exact sheaf reason", dec.nodata_reason);

  /* The H^1 blocker outranks every solver hook (documented order 1). */
  g_skill_calls = g_egraph_calls = g_include_calls = 0;
  cyber::iso::CognitiveCore::Hooks hooks{};
  hooks.try_skill_match = skill_hit;
  hooks.try_egraph_rewrite = egraph_hit;
  hooks.try_include_resolve = include_hit;
  const cyber::iso::CognitiveCore core_h(hooks);
  dec = core_h.analyze_and_plan(scope, cx, "src", "goal",
                               "error: 'missing_fn' was not declared in this scope",
                               /*allow_llm_dispatch=*/true);
  check(dec.path == cyber::iso::SolvePath::ProbeFirst,
        "probe: H^1 blocker wins over all zero-LLM hooks");
  check(dec.nodata_reason == "PROBE:sheaf-h1-obstruction-needs-witness",
        "probe: blocker keeps its exact reason");
  check(g_skill_calls == 0 && g_egraph_calls == 0 && g_include_calls == 0,
        "probe: no solver hook runs before the blocker");
}

}  // namespace

int main() {
  test_promoted_skill_is_zero_llm();
  test_skill_declines_then_egraph();
  test_structural_include_repair();
  test_no_hooks_rung3_is_typed_nodata();
  test_no_hooks_with_dispatch_is_leaf();
  test_sheaf_h1_probe_first();
  test_high_uncertainty_probe();
  test_hallucinated_member_rejected();
  test_legal_member_passes();
  test_nogood_violation();
  test_empty_whitelist_skips_member_check();
  test_deterministic_digest();
  test_digest_is_not_constant();
  test_scope_identifier_lookup();
  test_zero_llm_priority_order();
  test_rung3_differential_zero_llm_calls();
  test_probe_first_boundaries_and_priority();

  std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
