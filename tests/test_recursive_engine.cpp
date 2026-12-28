#include "cyber/recursive_engine.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks   = 0;

void check_impl(bool cond, const char* expr, int line) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL [line " << line << "]: " << expr << "\n";
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64) {
        return false;
    }
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool near(double a, double b, double eps = 1e-6) {
    return std::fabs(a - b) <= eps;
}

using namespace cyber::recursive;

// ---------------------------------------------------------------------------
// 0. Cryptographic & Statistical Primitives
// ---------------------------------------------------------------------------
void test_sha256_and_clopper_pearson() {
    // FIPS 180-4 known-answer vectors.
    CHECK(sha256_hex("") ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(sha256_hex("abc") ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Exact Clopper-Pearson one-sided 95% lower bounds.
    CHECK(near(clopper_pearson_lower_bound(0, 0, 0.05), 0.0));
    CHECK(near(clopper_pearson_lower_bound(0, 10, 0.05), 0.0));
    CHECK(near(clopper_pearson_lower_bound(1, 1, 0.05), 0.05));
    CHECK(near(clopper_pearson_lower_bound(10, 10, 0.05), std::pow(0.05, 0.1), 1e-9));
    // 9/10 one-sided 95% CP lower bound solves 10 p^9 - 9 p^10 = 0.05 => ~0.605837.
    const double p9_10 = clopper_pearson_lower_bound(9, 10, 0.05);
    const double lhs   = 10.0 * std::pow(p9_10, 9.0) - 9.0 * std::pow(p9_10, 10.0);
    CHECK(near(lhs, 0.05, 1e-9));
    CHECK(near(p9_10, 0.605837, 1e-5));
    // Monotonicity.
    CHECK(clopper_pearson_lower_bound(95, 100, 0.05) > clopper_pearson_lower_bound(90, 100, 0.05));
    CHECK(clopper_pearson_lower_bound(95, 100, 0.05) < 0.95);
    // Hard depth cap enforcement.
    RecursionBudget b;
    b.max_depth = 99;
    CHECK(b.effective_max_depth() == kHardMaxDepth);
}

// ---------------------------------------------------------------------------
// 1. Subsystem 1: Bounded Recursive Latent Settlement
// ---------------------------------------------------------------------------
void test_latent_settle() {
    const LatentState init = {10.0, -6.0};
    auto contractive_step  = [](const LatentState& z, std::uint32_t /*r*/) -> LatentState {
        return {0.25 * z[0], 0.25 * z[1]};
    };

    // Differential: flat control (max_depth == 0) vs recursive (max_depth == 5).
    RecursionBudget b_flat;
    b_flat.max_depth = 0;
    const auto flat  = run_recursive_latent_settle(init, b_flat, contractive_step);
    CHECK(flat.ok);
    CHECK(flat.telemetry.flat_control);
    CHECK(flat.rounds_run == 0);
    CHECK(near(flat.final_state[0], 10.0));
    CHECK(near(flat.final_state[1], -6.0));
    CHECK(is_sha256_hex(flat.telemetry.receipt_sha256));

    RecursionBudget b_rec;
    b_rec.max_depth       = 6;
    b_rec.contraction_tol = 1e-2;
    const auto rec        = run_recursive_latent_settle(init, b_rec, contractive_step);
    CHECK(rec.ok);
    CHECK(!rec.telemetry.flat_control);
    CHECK(rec.converged);
    CHECK(rec.rounds_run > 0 && rec.rounds_run <= 6);
    CHECK(std::fabs(rec.final_state[0]) < std::fabs(flat.final_state[0]));
    CHECK(rec.telemetry.last_rho < 0.3);
    CHECK(is_sha256_hex(rec.telemetry.receipt_sha256));
    CHECK(rec.telemetry.receipt_sha256 != flat.telemetry.receipt_sha256);

    // Deterministic receipt equivalence.
    const auto rec2 = run_recursive_latent_settle(init, b_rec, contractive_step);
    CHECK(rec.telemetry.receipt_sha256 == rec2.telemetry.receipt_sha256);

    // Non-contractive divergence abort (rho >= max_rho after step 2).
    auto diverging_step = [](const LatentState& z, std::uint32_t /*r*/) -> LatentState {
        return {1.5 * z[0], 1.5 * z[1]};
    };
    const auto div = run_recursive_latent_settle({1.0, 1.0}, b_rec, diverging_step);
    CHECK(!div.ok);
    CHECK(div.telemetry.aborted_non_contractive);
    CHECK(div.telemetry.nodata_reason == "NODATA:recursive-non-contractive");
    CHECK(div.rounds_run == 2);
    CHECK(div.telemetry.last_rho >= b_rec.max_rho);
    CHECK(is_sha256_hex(div.telemetry.receipt_sha256));

    // Period-2 cycle detection with relaxed max_rho so visited_hashes fires.
    RecursionBudget b_cyc;
    b_cyc.max_depth = 6;
    b_cyc.max_rho   = 1.1;
    auto cycle_step = [](const LatentState& z, std::uint32_t /*r*/) -> LatentState {
        return {-z[0], -z[1]};
    };
    const auto cyc = run_recursive_latent_settle({2.0, -3.0}, b_cyc, cycle_step);
    CHECK(!cyc.ok);
    CHECK(cyc.telemetry.cycles_blocked == 1);
    CHECK(cyc.telemetry.nodata_reason == "NODATA:recursive-cycle");
    CHECK(is_sha256_hex(cyc.telemetry.receipt_sha256));

    // Sequential-EDFL anytime-valid early stop.
    RecursionBudget b_edfl;
    b_edfl.max_depth           = 6;
    b_edfl.contraction_tol     = 1e-12;
    b_edfl.edfl_alpha          = 0.05;
    b_edfl.edfl_stop_threshold = 20.0;
    auto gentle_step           = [](const LatentState& z, std::uint32_t /*r*/) -> LatentState {
        return {0.8 * z[0], 0.8 * z[1]};
    };
    auto e_val_fn = [](const LatentState&, const LatentState&, std::uint32_t r) -> double {
        return (r >= 2) ? 25.0 : 4.0;
    };
    const auto edfl = run_recursive_latent_settle({1.0, 0.0}, b_edfl, gentle_step, e_val_fn);
    CHECK(edfl.ok);
    CHECK(edfl.converged);
    CHECK(edfl.telemetry.stopped_edfl);
    CHECK(edfl.rounds_run == 2);
    CHECK(edfl.telemetry.last_e_value >= 20.0);
    CHECK(is_sha256_hex(edfl.telemetry.receipt_sha256));

    // NaN & Inf rejection (fail closed).
    auto nan_step = [](const LatentState& z, std::uint32_t /*r*/) -> LatentState {
        return {std::numeric_limits<double>::quiet_NaN(), z[1]};
    };
    const auto nan_res = run_recursive_latent_settle({1.0, 2.0}, b_rec, nan_step);
    CHECK(!nan_res.ok);
    CHECK(nan_res.telemetry.nodata_reason == "NODATA:non-finite-state");
    CHECK(is_sha256_hex(nan_res.telemetry.receipt_sha256));

    const auto inf_init = run_recursive_latent_settle(
        {std::numeric_limits<double>::infinity(), 0.0}, b_rec, contractive_step);
    CHECK(!inf_init.ok);
    CHECK(inf_init.telemetry.nodata_reason == "NODATA:non-finite-state");

    // Hard budget exhaustion (max_tokens).
    RecursionBudget b_tok;
    b_tok.max_depth  = 6;
    b_tok.max_tokens = 2;
    const auto tok   = run_recursive_latent_settle({1.0, 2.0}, b_tok, gentle_step);
    CHECK(tok.telemetry.stopped_budget);
    CHECK(tok.telemetry.nodata_reason == "NODATA:budget-exhausted");
}

// ---------------------------------------------------------------------------
// 2. Subsystem 2: Fractal Sheaf Decomposition
// ---------------------------------------------------------------------------
void test_fractal_sheaf() {
    // Consistent multi-module repo: router references CodecHeader from codec,
    // ui is unrelated and MUST remain masked as [MASKED_SUBTREE ...].
    const std::vector<RepoFileUnit> consistent_repo = {
        {"src/net/router.cpp",
         "int route_packet(const CodecHeader& h) { return codec_encode(h, 42); }\n",
         "net", ""},
        {"src/codec/codec.hpp",
         "struct CodecHeader { uint32_t magic; uint32_t version; };\n"
         "int codec_encode(const CodecHeader& h, int len);\n",
         "codec", ""},
        {"src/codec/codec.cpp",
         "int codec_encode(const CodecHeader& h, int len) { return len; }\n",
         "codec", ""},
        {"src/ui/panel.cpp",
         "struct PanelTheme { int dark_mode; };\n"
         "void draw_panel(const PanelTheme& t) {}\n",
         "ui", ""},
    };

    // Differential: flat control (max_depth == 0) vs recursive (max_depth == 4).
    RecursionBudget b_flat;
    b_flat.max_depth = 0;
    const auto flat  = run_fractal_sheaf_decompose(consistent_repo, "router", b_flat);
    CHECK(flat.telemetry.flat_control);
    CHECK(flat.subtrees_masked == 0);
    CHECK(flat.telemetry.depth_reached == 0);
    CHECK(!flat.any_truncated);
    CHECK(is_sha256_hex(flat.telemetry.receipt_sha256));

    RecursionBudget b_rec;
    b_rec.max_depth = 4;
    const auto rec  = run_fractal_sheaf_decompose(
        consistent_repo, "router", b_rec, {}, {}, 1, 2048);
    CHECK(!rec.telemetry.flat_control);
    CHECK(rec.telemetry.depth_reached >= 1);
    CHECK(!rec.any_truncated);
    CHECK(rec.total_h1_obstructions == 0);
    CHECK(rec.conflicts.empty());
    // codec module MUST be lazily expanded because router references CodecHeader / codec_encode!
    bool codec_lazily_expanded = false;
    bool ui_still_masked       = false;
    for (const auto& h : rec.masked_handles) {
        if (h.expanded && h.expanded_reason.rfind("lazy-ref:", 0) == 0) {
            for (const auto& fp : h.files) {
                if (fp.find("codec") != std::string::npos) {
                    codec_lazily_expanded = true;
                }
            }
        }
        if (!h.expanded) {
            for (const auto& fp : h.files) {
                if (fp == "src/ui/panel.cpp") {
                    ui_still_masked = true;
                    CHECK(h.handle_text.rfind("[MASKED_SUBTREE id=", 0) == 0);
                    CHECK(h.handle_text.find("sha256=" + h.sha256_16) != std::string::npos);
                    CHECK(h.sha256_16.size() == 16);
                }
            }
        }
    }
    CHECK(codec_lazily_expanded);
    CHECK(ui_still_masked);
    CHECK(rec.subtrees_masked >= 1);
    CHECK(rec.active_context.find("[MASKED_SUBTREE id=") != std::string::npos);
    // Every single input file is accounted for (expanded OR masked — zero silent truncation).
    CHECK(rec.expanded_files.size() + rec.masked_files.size() == consistent_repo.size());
    CHECK(is_sha256_hex(rec.telemetry.receipt_sha256));
    CHECK(rec.telemetry.receipt_sha256 != flat.telemetry.receipt_sha256);

    // Contradictory ABI repo: H1 > 0 obstruction MUST be detected!
    const std::vector<RepoFileUnit> conflicting_repo = {
        {"src/a/codec.hpp",
         "struct CodecHeader { uint32_t magic; uint32_t version; };\n"
         "int codec_encode(const CodecHeader& h, int len);\n",
         "alpha", ""},
        {"src/b/codec_alt.cpp",
         "struct CodecHeader { uint32_t magic; uint64_t version; uint64_t flags; };\n"
         "double codec_encode(const CodecHeader& h, double scale) { return scale; }\n",
         "beta", ""},
        {"src/c/ui_idle.cpp",
         "void draw_idle() {}\n",
         "gamma", ""},
    };
    const auto bad = run_fractal_sheaf_decompose(
        conflicting_repo, "codec", b_rec, {}, {}, 1, 2048);
    CHECK(!bad.any_truncated);
    CHECK(bad.total_h1_obstructions >= 2);
    bool saw_struct_conflict = false;
    bool saw_func_conflict   = false;
    for (const auto& c : bad.conflicts) {
        if (c.symbol_name == "CodecHeader" && c.kind == "struct-abi-mismatch") {
            saw_struct_conflict = true;
        }
        if (c.symbol_name == "codec_encode" && c.kind == "function-abi-mismatch") {
            saw_func_conflict = true;
        }
    }
    CHECK(saw_struct_conflict);
    CHECK(saw_func_conflict);
    CHECK(bad.active_context.find("[SHEAF_OBSTRUCTIONS count=") != std::string::npos);

    // Tight token budget explicitly sets any_truncated = true and NODATA:budget-exhausted.
    RecursionBudget b_tight;
    b_tight.max_depth  = 4;
    b_tight.max_tokens = 2;
    const auto trunc   = run_fractal_sheaf_decompose(consistent_repo, "", b_tight, {}, {}, 1, 2048);
    CHECK(trunc.any_truncated);
    CHECK(trunc.telemetry.stopped_budget);
    CHECK(trunc.telemetry.nodata_reason == "NODATA:budget-exhausted");
}

// ---------------------------------------------------------------------------
// 3. Subsystem 3: Bounded Recursive Abduction and Verification
// ---------------------------------------------------------------------------
void test_recursive_abduction() {
    auto resolve_fn = [](const std::string& goal, std::uint32_t) -> ResolutionOutcome {
        if (goal == "root") {
            return {AbductionStatus::MissingPremise, 0.0, {"p1", "p2"}, "needs p1 & p2"};
        }
        if (goal == "p1") {
            return {AbductionStatus::MissingPremise, 0.0, {"leaf_a"}, "needs leaf_a"};
        }
        if (goal == "p2") {
            return {AbductionStatus::Verified, 0.9, {}, "axiom p2"};
        }
        if (goal == "leaf_a") {
            return {AbductionStatus::Verified, 0.8, {}, "axiom leaf_a"};
        }
        return {AbductionStatus::Failed, 0.0, {}, "unknown"};
    };
    auto discover_fn = [](const std::string&,
                          const std::vector<std::string>& missing,
                          std::uint32_t) -> std::vector<std::string> {
        return missing;
    };

    // Differential: flat control (max_depth == 0) cannot spawn children.
    RecursionBudget b_flat;
    b_flat.max_depth = 0;
    const auto flat  = recursive_abduct_and_verify("root", b_flat, resolve_fn, discover_fn);
    CHECK(!flat.verified);
    CHECK(flat.telemetry.flat_control);
    CHECK(flat.root.children.empty());
    CHECK(is_sha256_hex(flat.telemetry.receipt_sha256));

    // Recursive depth=3 resolves full tree with bottom-up min confidence = 0.8.
    RecursionBudget b_rec;
    b_rec.max_depth = 3;
    const auto rec  = recursive_abduct_and_verify("root", b_rec, resolve_fn, discover_fn);
    CHECK(rec.verified);
    CHECK(!rec.telemetry.flat_control);
    CHECK(rec.telemetry.depth_reached == 2);
    CHECK(near(rec.root_confidence, 0.8));
    CHECK(rec.root.children.size() == 2);
    CHECK(is_sha256_hex(rec.telemetry.receipt_sha256));

    // Cyclic graph A -> B -> A terminates with cycles_blocked > 0.
    auto cyc_resolve = [](const std::string& goal, std::uint32_t) -> ResolutionOutcome {
        if (goal == "A") {
            return {AbductionStatus::MissingPremise, 0.0, {"B"}, ""};
        }
        return {AbductionStatus::MissingPremise, 0.0, {"A"}, ""};
    };
    const auto cyc = recursive_abduct_and_verify("A", b_rec, cyc_resolve, discover_fn);
    CHECK(!cyc.verified);
    CHECK(cyc.telemetry.cycles_blocked >= 1);
    CHECK(cyc.root.status == AbductionStatus::CycleBlocked);
    CHECK(is_sha256_hex(cyc.telemetry.receipt_sha256));

    // Conflict resolution with Sequential-EDFL early stop across multiple alternatives.
    int calls = 0;
    auto or_resolve = [&](const std::string& goal, std::uint32_t) -> ResolutionOutcome {
        ++calls;
        if (goal == "root_c") {
            return {AbductionStatus::Conflict, 0.0, {"alt1", "alt2"}, "contradiction"};
        }
        if (goal == "alt1") {
            return {AbductionStatus::Verified, 0.99, {}, "strong proof"};
        }
        return {AbductionStatus::Verified, 0.5, {}, "weak proof"};
    };
    const auto or_res = recursive_abduct_and_verify("root_c", b_rec, or_resolve, discover_fn);
    CHECK(or_res.verified);
    CHECK(or_res.telemetry.stopped_edfl);
    CHECK(calls == 2); // alt2 skipped due to EDFL early stop!
    CHECK(near(or_res.root_confidence, 0.99));
}

// ---------------------------------------------------------------------------
// 4. Subsystem 4: Bounded Recursive Tournament (PDR / RTV)
// ---------------------------------------------------------------------------
void test_recursive_tournament() {
    // Lying producer pre-fills judge_score=1.0, judge_pass=true on weak candidates!
    const std::vector<TournamentCandidate> cands = {
        {"c1", "alpha", 1.0, true, "self-claimed", ""},
        {"c2", "beta", 1.0, true, "self-claimed", ""},
        {"c3", "gamma", 1.0, true, "self-claimed", ""},
        {"c4", "delta", 1.0, true, "self-claimed", ""},
    };
    auto judge_fn = [](const TournamentCandidate& c) -> JudgeVerdict {
        if (c.content.find("SYNTH") != std::string::npos) {
            return {0.92, true, "merged winner"};
        }
        if (c.content == "alpha") {
            return {0.55, false, "partial"};
        }
        if (c.content == "beta") {
            return {0.52, false, "partial"};
        }
        if (c.content == "gamma") {
            return {0.50, false, "partial"};
        }
        return {0.48, false, "partial"};
    };
    auto distill_fn = [](const TournamentCandidate& l,
                         const TournamentCandidate& r,
                         std::uint32_t              depth) -> TournamentCandidate {
        TournamentCandidate m;
        m.id          = "m_" + std::to_string(depth) + "_" + l.id + "_" + r.id;
        m.content     = "SYNTH(" + l.content + "+" + r.content + ")";
        m.judge_score = 1.0; // producer attempt to lie — must be ignored!
        m.judge_pass  = true;
        return m;
    };

    // Differential: flat control (max_depth == 0) never calls distill_fn.
    RecursionBudget b_flat;
    b_flat.max_depth = 0;
    const auto flat  = run_recursive_tournament_pdr(cands, b_flat, judge_fn, distill_fn);
    CHECK(flat.ok);
    CHECK(flat.telemetry.flat_control);
    CHECK(flat.distill_calls == 0);
    CHECK(flat.judge_calls == 4);
    CHECK(!flat.winner.judge_pass); // producer lie rejected!
    CHECK(near(flat.winner.judge_score, 0.55));
    CHECK(is_sha256_hex(flat.telemetry.receipt_sha256));

    // Recursive tournament merges contested pairs and verifies via judge.
    RecursionBudget b_rec;
    b_rec.max_depth = 3;
    const auto rec  = run_recursive_tournament_pdr(cands, b_rec, judge_fn, distill_fn);
    CHECK(rec.ok);
    CHECK(!rec.telemetry.flat_control);
    CHECK(rec.distill_calls >= 1);
    CHECK(rec.judge_calls > 4);
    CHECK(rec.winner.judge_pass);
    CHECK(near(rec.winner.judge_score, 0.92));
    CHECK(rec.winner.judge_score > flat.winner.judge_score);
    CHECK(is_sha256_hex(rec.telemetry.receipt_sha256));
    CHECK(rec.telemetry.receipt_sha256 != flat.telemetry.receipt_sha256);

    // Overwhelming verified dominance triggers Sequential-EDFL early stop.
    const std::vector<TournamentCandidate> dom_cands = {
        {"strong", "good_impl", 0.0, false, "", ""},
        {"weak", "bad_impl", 1.0, true, "", ""},
    };
    auto dom_judge = [](const TournamentCandidate& c) -> JudgeVerdict {
        if (c.content == "good_impl") {
            return {0.98, true, "verified"};
        }
        return {0.02, false, "broken"};
    };
    const auto dom = run_recursive_tournament_pdr(dom_cands, b_rec, dom_judge, distill_fn);
    CHECK(dom.ok);
    CHECK(dom.telemetry.stopped_edfl);
    CHECK(dom.distill_calls == 0);
    CHECK(dom.winner.id == "strong");

    // NaN judge score fails closed.
    auto nan_judge = [](const TournamentCandidate&) -> JudgeVerdict {
        return {std::numeric_limits<double>::quiet_NaN(), false, "nan"};
    };
    const auto nan_t = run_recursive_tournament_pdr(dom_cands, b_rec, nan_judge, distill_fn);
    CHECK(!nan_t.ok);
    CHECK(nan_t.telemetry.nodata_reason == "NODATA:non-finite-judge-score");
}

// ---------------------------------------------------------------------------
// 5. Subsystem 5: Recursive Skill Trace Compilation & Meta-Composition
// ---------------------------------------------------------------------------
void test_recursive_skill_compiler() {
    const std::vector<SkillStep> steps = {
        {"parse", "parse_ast", "raw_src", "ast_ok", sha256_hex("e1"), true},
        {"check", "type_check", "ast_ok", "typed_ok", sha256_hex("e2"), true},
        {"check", "type_check", "ast_ok", "typed_ok", sha256_hex("e2"), true}, // dup cycle!
        {"emit", "emit_ir", "typed_ok", "ir_ok", sha256_hex("e3"), true},
        {"verify", "verify_ir", "ir_ok", "done", sha256_hex("e4"), true},
    };

    // Missing holdout MUST report explicit NODATA:no-holdout.
    RecursionBudget b_rec;
    b_rec.max_depth = 3;
    const auto no_ho = compile_recursive_skill_trace("t_no_ho", steps, 0, 0, b_rec);
    CHECK(!no_ho.verified);
    CHECK(near(no_ho.cp95_lb, 0.0));
    CHECK(no_ho.telemetry.nodata_reason == "NODATA:no-holdout");
    CHECK(is_sha256_hex(no_ho.content_sha256));
    CHECK(is_sha256_hex(no_ho.telemetry.receipt_sha256));

    // Differential: flat control (max_depth == 0) preserves raw steps without compression.
    RecursionBudget b_flat;
    b_flat.max_depth = 0;
    const auto flat  = compile_recursive_skill_trace("t1", steps, 98, 100, b_flat, 0.90);
    CHECK(flat.telemetry.flat_control);
    CHECK(flat.recursion_depth == 0);
    CHECK(flat.steps.size() == steps.size());
    CHECK(flat.verified);
    CHECK(flat.cp95_lb >= 0.90);

    // Recursive compilation deduplicates cyclic step and compresses chain recursively.
    const auto rec = compile_recursive_skill_trace("t1", steps, 98, 100, b_rec, 0.90);
    CHECK(!rec.telemetry.flat_control);
    CHECK(rec.verified);
    CHECK(rec.telemetry.cycles_blocked == 1);
    CHECK(rec.recursion_depth >= 1);
    CHECK(rec.steps.size() < flat.steps.size());
    CHECK(near(rec.cp95_lb, flat.cp95_lb, 1e-12));
    CHECK(is_sha256_hex(rec.content_sha256));
    CHECK(rec.content_sha256 != flat.content_sha256);

    // Below CP95 floor fails closed.
    const auto low_cp = compile_recursive_skill_trace("t_low", steps, 90, 100, b_rec, 0.90);
    CHECK(!low_cp.verified);
    CHECK(low_cp.cp95_lb < 0.90);
    CHECK(low_cp.telemetry.nodata_reason == "NODATA:cp95-below-floor");

    // Meta-composition of two distinct verified skills.
    const std::vector<SkillStep> steps_b = {
        {"opt", "opt_ir", "done", "opt_ok", sha256_hex("e5"), true},
        {"link", "link_bin", "opt_ok", "bin_ok", sha256_hex("e6"), true},
    };
    const auto rec_b = compile_recursive_skill_trace("t2", steps_b, 99, 100, b_rec, 0.90);
    CHECK(rec_b.verified);

    // Self-composition cycle fails closed.
    const auto self_comp = compose_recursive_skills("self", rec, rec, 99, 100, b_rec, 0.90);
    CHECK(!self_comp.verified);
    CHECK(self_comp.telemetry.cycles_blocked == 1);
    CHECK(self_comp.telemetry.nodata_reason == "NODATA:recursive-cycle");

    // Valid meta-composition with holdout evidence.
    RecursionBudget b_comp;
    b_comp.max_depth = 4;
    const auto comp  = compose_recursive_skills("t1_plus_t2", rec, rec_b, 99, 100, b_comp, 0.90);
    CHECK(comp.verified);
    CHECK(comp.recursion_depth == std::max(rec.recursion_depth, rec_b.recursion_depth) + 1);
    CHECK(comp.parent_skill_hashes.size() == 2);
    CHECK(comp.parent_skill_hashes[0] == rec.content_sha256);
    CHECK(comp.parent_skill_hashes[1] == rec_b.content_sha256);
    CHECK(comp.cp95_lb >= 0.90);
    CHECK(is_sha256_hex(comp.content_sha256));
    CHECK(is_sha256_hex(comp.telemetry.receipt_sha256));

    // Composite without holdout fails closed with NODATA:no-holdout.
    const auto comp_no_ho = compose_recursive_skills("t_nh", rec, rec_b, 0, 0, b_comp, 0.90);
    CHECK(!comp_no_ho.verified);
    CHECK(comp_no_ho.telemetry.nodata_reason == "NODATA:no-holdout");

    // Exceeding max_depth fails closed.
    RecursionBudget b_shallow;
    b_shallow.max_depth = 1;
    const auto too_deep = compose_recursive_skills("td", rec, rec_b, 99, 100, b_shallow, 0.90);
    CHECK(!too_deep.verified);
    CHECK(too_deep.telemetry.nodata_reason == "NODATA:max-depth-exceeded");
}

} // namespace

int main() {
    test_sha256_and_clopper_pearson();
    test_latent_settle();
    test_fractal_sheaf();
    test_recursive_abduction();
    test_recursive_tournament();
    test_recursive_skill_compiler();

    std::cout << "test_recursive_engine: " << g_checks << " checks, "
              << g_failures << " failures\n";
    return (g_failures == 0) ? 0 : 1;
}
