/*
 * L11.1 / REQ-31-31 - Zero-Quarantine FrontierArena registry.
 *
 * Drives the real cyber::frontier API:
 *   - a passing engine promotes to PROD_FRONTIER;
 *   - a failed null ablation mutates (never promotes);
 *   - a tie mutates and keeps the negative receipt;
 *   - a non-classical execution-class tag is rejected with RED;
 *   - the registry retains every negative receipt with its exact reason;
 *   - equal trial inputs produce equal receipt SHA-256;
 *   - the receipt JSON carries execution_class and
 *     no_quantum_speedup_claimed;
 *   - hook registration runs create/run/oracle/null/destroy, and an
 *     independent oracle hook overrides an engine's self-certification;
 *   - the matched-control TOST helper separates a real gain from a tie.
 *
 * Negative control: the passing engine is mutated one gate at a time (oracle,
 * null, sanitizer, SESOI, p-value, execution class) and each case MUST leave
 * PROD_FRONTIER, proving the promotion predicate is not vacuous.
 */
#include "cyber/frontier_arena.hpp"

#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

int failures = 0;
long checks = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        ++checks;                                                                   \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            ++failures;                                                             \
        }                                                                           \
    } while (0)

#define CHECK_EQ(a, b)                                                              \
    do {                                                                            \
        ++checks;                                                                   \
        if ((a) != (b)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a,   \
                         #b);                                                       \
            ++failures;                                                             \
        }                                                                           \
    } while (0)

using cyber::frontier::AnsatzNode;
using cyber::frontier::ArenaDecision;
using cyber::frontier::ArenaEngineHooks;
using cyber::frontier::ArenaLoadOptions;
using cyber::frontier::ArenaMutation;
using cyber::frontier::ArenaReceipt;
using cyber::frontier::ArenaReceiptLineage;
using cyber::frontier::ArenaReceiptVerification;
using cyber::frontier::ArenaStatus;
using cyber::frontier::ArenaTrialConfig;
using cyber::frontier::ArenaTrialResult;
using cyber::frontier::FrontierArena;
using cyber::frontier::KeyEpochEntry;
using cyber::frontier::KeyEpochRegistry;
using cyber::frontier::KeyEpochRegistryAnchor;
using cyber::frontier::KeyEpochRegistryAnchorState;
using cyber::frontier::KeyEpochRegistryAuth;
using cyber::frontier::KeyEpochRegistryLoadOptions;
using cyber::frontier::KeyEpochState;
using cyber::frontier::kMaxAnsatzNodes;
using cyber::frontier::kMaxLineageDepth;
using cyber::frontier::key_epoch_registry_digest;
using cyber::frontier::load_arena_receipts;
using cyber::frontier::load_key_epoch_registry;
using cyber::frontier::load_key_epoch_registry_anchor;
using cyber::frontier::parse_key_epoch_registry;
using cyber::frontier::resolve_ansatz_lineage;
using cyber::frontier::save_key_epoch_registry;
using cyber::frontier::save_key_epoch_registry_anchor;
using cyber::frontier::append_key_epoch_entry;

/* Observed (scenario -> verification state) rows, printed by main().  Every
 * row is recorded from a measured outcome, never asserted by hand. */
std::vector<std::pair<std::string, std::string>> g_verification_matrix;

void record_state(const std::string& scenario,
                  cyber::frontier::ArenaReceiptVerification state) {
    g_verification_matrix.emplace_back(
        scenario, cyber::frontier::arena_receipt_verification_name(state));
}

void record_refusal(const std::string& scenario, const std::string& reason) {
    g_verification_matrix.emplace_back(scenario, reason);
}

ArenaEngineHooks basic_hooks(const char* engine_id = "E01") {
    ArenaEngineHooks hooks;
    hooks.engine_id = engine_id;
    hooks.engine_name = "Base";
    hooks.mathematical_family = "control";
    return hooks;
}

ArenaTrialResult passing_trial() {
    ArenaTrialResult trial;
    trial.engine_id = "E01";
    trial.matched_control_id = "C_HYSTERETIC";
    trial.scalar_oracle_ok = true;
    trial.null_ablation_ok = true;
    trial.sanitizer_clean = true;
    trial.effect_vs_control = 0.12;
    trial.sesoi_threshold = 0.05;
    trial.tost_p_value = 0.01;
    return trial;
}

void check_decision(const ArenaDecision& decision, ArenaStatus status,
                    const char* reason) {
    CHECK(decision.next_status == status);
    CHECK_EQ(decision.reason, std::string(reason));
}

void test_pass_promotes() {
    FrontierArena arena;
    CHECK(arena.register_engine(basic_hooks()));
    const ArenaDecision decision = arena.record_trial(passing_trial());
    check_decision(decision, ArenaStatus::ProdFrontier,
                   "PROMOTED:beat-matched-control-by-sesoi");
    CHECK_EQ(arena.receipts().size(), std::size_t{1});
    CHECK_EQ(arena.receipts()[0].receipt_sha256.size(), std::size_t{64});
    const auto status = arena.status_of("E01");
    CHECK(status.has_value() && *status == ArenaStatus::ProdFrontier);
}

void test_every_failed_gate_mutates() {
    /* Oracle, null and sanitizer each independently block promotion. */
    {
        auto trial = passing_trial();
        trial.scalar_oracle_ok = false;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::MutateNext,
                       "MUTATE_NEXT:failed-oracle-or-null-or-sanitizer");
    }
    {
        auto trial = passing_trial();
        trial.null_ablation_ok = false;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::MutateNext,
                       "MUTATE_NEXT:failed-oracle-or-null-or-sanitizer");
    }
    {
        auto trial = passing_trial();
        trial.sanitizer_clean = false;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::MutateNext,
                       "MUTATE_NEXT:failed-oracle-or-null-or-sanitizer");
    }
}

void test_tie_mutates() {
    auto trial = passing_trial();
    trial.effect_vs_control = 0.0;
    trial.tost_p_value = 0.5;
    check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                   ArenaStatus::MutateNext,
                   "MUTATE_NEXT:did-not-clear-sesoi-evolve-ansatz");
}

void test_boundaries_are_not_vacuous() {
    /* Exactly on the bar promotes; one ulp below the bar mutates. */
    {
        auto trial = passing_trial();
        trial.effect_vs_control = trial.sesoi_threshold;
        trial.tost_p_value = 0.05;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::ProdFrontier,
                       "PROMOTED:beat-matched-control-by-sesoi");
    }
    {
        auto trial = passing_trial();
        trial.effect_vs_control = 0.049999;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::MutateNext,
                       "MUTATE_NEXT:did-not-clear-sesoi-evolve-ansatz");
    }
    {
        auto trial = passing_trial();
        trial.tost_p_value = 0.050001;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::MutateNext,
                       "MUTATE_NEXT:did-not-clear-sesoi-evolve-ansatz");
    }
    {
        auto trial = passing_trial();
        trial.sesoi_threshold = 0.0;
        check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                       ArenaStatus::MutateNext,
                       "MUTATE_NEXT:invalid-trial-nodata");
    }
}

void test_non_classical_tag_rejected() {
    auto trial = passing_trial();
    trial.execution_class = "quantum_hardware";
    check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                   ArenaStatus::MutateNext,
                   "MUTATE_NEXT:RED:invalid-execution-class-tag");
}

void test_registry_retains_every_negative_receipt() {
    FrontierArena arena;
    CHECK(arena.register_engine(basic_hooks()));

    auto failed = passing_trial();
    failed.null_ablation_ok = false;
    arena.record_trial(failed);

    auto tie = passing_trial();
    tie.effect_vs_control = 0.0;
    tie.tost_p_value = 0.5;
    arena.record_trial(tie);

    arena.record_trial(passing_trial()); /* later promotion must not erase */

    CHECK_EQ(arena.receipts().size(), std::size_t{3});
    CHECK_EQ(arena.trial_count("E01"), std::size_t{3});
    const auto status = arena.status_of("E01");
    CHECK(status.has_value() && *status == ArenaStatus::ProdFrontier);

    const auto negatives = arena.negative_receipts();
    CHECK_EQ(negatives.size(), std::size_t{2});
    CHECK_EQ(negatives[0].decision.reason,
             std::string("MUTATE_NEXT:failed-oracle-or-null-or-sanitizer"));
    CHECK_EQ(negatives[1].decision.reason,
             std::string("MUTATE_NEXT:did-not-clear-sesoi-evolve-ansatz"));
    CHECK_EQ(arena.receipts_for("E01").size(), std::size_t{3});
}

void test_same_inputs_same_receipt_sha() {
    const ArenaTrialResult trial = passing_trial();
    FrontierArena a;
    FrontierArena b;
    a.record_trial(trial);
    b.record_trial(trial);
    CHECK_EQ(a.receipts()[0].receipt_sha256, b.receipts()[0].receipt_sha256);
    CHECK_EQ(a.receipts()[0].canonical_payload(),
             b.receipts()[0].canonical_payload());

    auto changed = trial;
    changed.effect_vs_control = 0.13;
    FrontierArena c;
    c.record_trial(changed);
    CHECK(a.receipts()[0].receipt_sha256 != c.receipts()[0].receipt_sha256);
}

void test_experiment_receipt_is_unified() {
    using cyber::experiment::ExperimentVerdict;
    using cyber::experiment::validate_experiment_receipt;

    FrontierArena arena;
    arena.record_trial(passing_trial());
    const auto e = cyber::frontier::experiment_receipt(arena.receipts()[0]);
    CHECK_EQ(e.baseline_id, std::string("C_HYSTERETIC"));
    CHECK(e.verdict == ExperimentVerdict::Held);
    CHECK_EQ(e.ablations.size(), std::size_t{2});
    CHECK(e.seeds.empty());
    CHECK(!e.seeds_nodata.empty());
    CHECK(!e.payload_sha256.empty());

    const auto ok = validate_experiment_receipt(e);
    CHECK(ok.ok);

    auto tampered = e;
    tampered.decision_rule = "promote on any positive effect";
    const auto bad_rule = validate_experiment_receipt(tampered);
    CHECK(!bad_rule.ok && bad_rule.reason == "RED:preregistration-digest-mismatch");

    auto no_control = e;
    no_control.baseline_id.clear();
    const auto bad_control = validate_experiment_receipt(no_control);
    CHECK(!bad_control.ok && bad_control.reason == "NODATA:matched-control-absent");

    std::printf("  experiment=%s verdict=%s baseline=%s ablations=%zu\n",
                e.experiment_id.c_str(),
                cyber::experiment::experiment_verdict_name(e.verdict),
                e.baseline_id.c_str(), e.ablations.size());
}

void test_receipt_json_tags() {
    FrontierArena arena;
    arena.record_trial(passing_trial());
    const std::string json = arena.receipts()[0].to_json();
    CHECK(json.find("\"execution_class\":\"classical_cpu_deterministic\"") !=
          std::string::npos);
    CHECK(json.find("\"no_quantum_speedup_claimed\":true") != std::string::npos);
    CHECK(json.find("\"receipt_sha256\":\"") != std::string::npos);

    const std::string registry = arena.registry_json();
    CHECK(registry.find("\"no_quantum_speedup_claimed\":true") !=
          std::string::npos);
    CHECK(registry.find("\"receipts\":[") != std::string::npos);
}

/* ------------------------------------------------------------------ */
/* Hook registration                                                   */
/* ------------------------------------------------------------------ */

struct HookState {
    int runs = 0;
};

HookState g_hook_state;
bool g_oracle_hook = true;
bool g_null_hook = true;
std::string g_hook_engine_id = "E99";

void* hook_create(const ArenaTrialConfig&) {
    g_hook_state = HookState{};
    return &g_hook_state;
}

void hook_destroy(void* state) { CHECK(state == &g_hook_state); }

ArenaTrialResult hook_run(void* state, const ArenaTrialConfig& config) {
    static_cast<HookState*>(state)->runs++;
    ArenaTrialResult trial;
    trial.engine_id = g_hook_engine_id;
    /* matched_control_id intentionally empty: the arena fills it. */
    trial.scalar_oracle_ok = true; /* the engine's claim */
    trial.null_ablation_ok = true;
    trial.sanitizer_clean = true;
    trial.effect_vs_control = config.sesoi + 0.01;
    trial.sesoi_threshold = 0.0001; /* post-hoc; arena must overwrite */
    trial.tost_p_value = 0.01;
    return trial;
}

bool hook_oracle(void*) { return g_oracle_hook; }
bool hook_null(void*) { return g_null_hook; }

ArenaEngineHooks fake_hooks() {
    ArenaEngineHooks hooks;
    hooks.engine_id = "E99";
    hooks.engine_name = "FakeFrontier";
    hooks.mathematical_family = "control";
    hooks.matched_control_id = "C_FAKE";
    hooks.create = hook_create;
    hooks.destroy = hook_destroy;
    hooks.run_trial = hook_run;
    hooks.scalar_oracle = hook_oracle;
    hooks.null_ablation = hook_null;
    return hooks;
}

void test_registration_hooks() {
    FrontierArena arena;
    CHECK(arena.register_engine(fake_hooks()));
    CHECK(!arena.register_engine(fake_hooks())); /* duplicate refused */
    CHECK(arena.find("E99") != nullptr);
    CHECK_EQ(arena.engine_ids().size(), std::size_t{1});

    ArenaTrialConfig config;
    config.sesoi = 0.05;
    g_oracle_hook = true;
    g_null_hook = true;

    const auto out = arena.run_registered("E99", config);
    CHECK(out.ran);
    CHECK_EQ(out.nodata, std::string{});
    check_decision(out.decision, ArenaStatus::ProdFrontier,
                   "PROMOTED:beat-matched-control-by-sesoi");
    CHECK_EQ(g_hook_state.runs, 1);
    CHECK_EQ(arena.receipts().size(), std::size_t{1});
    CHECK_EQ(arena.receipts()[0].trial.matched_control_id,
             std::string("C_FAKE"));
    CHECK(std::abs(arena.receipts()[0].trial.sesoi_threshold - 0.05) < 1e-12);

    /* Independent judge overrides the engine's self-certification. */
    g_oracle_hook = false;
    const auto failed = arena.run_registered("E99", config);
    CHECK(failed.ran);
    check_decision(failed.decision, ArenaStatus::MutateNext,
                   "MUTATE_NEXT:failed-oracle-or-null-or-sanitizer");
    CHECK_EQ(arena.negative_receipts().size(), std::size_t{1});
    g_oracle_hook = true;

    const auto missing = arena.run_registered("E404", config);
    CHECK(!missing.ran);
    CHECK_EQ(missing.nodata, std::string("NODATA:engine-not-registered"));

    ArenaEngineHooks no_runner = fake_hooks();
    no_runner.engine_id = "E97";
    no_runner.run_trial = nullptr;
    CHECK(arena.register_engine(no_runner));
    const auto no_hook = arena.run_registered("E97", config);
    CHECK(!no_hook.ran);
    CHECK_EQ(no_hook.nodata, std::string("NODATA:no-run-trial-hook"));
}

void test_non_classical_registration_never_promotes() {
    FrontierArena arena;
    ArenaEngineHooks hooks = fake_hooks();
    hooks.engine_id = "E98";
    hooks.execution_class = "quantum_hardware";
    CHECK(arena.register_engine(hooks));

    g_hook_engine_id = "E98";
    ArenaTrialConfig config;
    config.sesoi = 0.05;
    const auto out = arena.run_registered("E98", config);
    g_hook_engine_id = "E99";

    CHECK(out.ran);
    check_decision(out.decision, ArenaStatus::MutateNext,
                   "MUTATE_NEXT:RED:invalid-execution-class-tag");
    CHECK_EQ(arena.negative_receipts().size(), std::size_t{1});
}

/* ------------------------------------------------------------------ */
/* Matched-control TOST helper                                         */
/* ------------------------------------------------------------------ */

void test_matched_control_tost() {
    const std::vector<double> candidate = {0.20, 0.22, 0.19, 0.21,
                                           0.23, 0.20, 0.22, 0.21};
    const std::vector<double> control = {0.10, 0.11, 0.09, 0.10,
                                        0.12, 0.11, 0.10, 0.11};

    const auto tost =
        cyber::frontier::matched_control_tost(candidate, control, 0.05);
    CHECK(tost.valid);
    CHECK(tost.effect > 0.09);
    CHECK(tost.clears_sesoi);
    CHECK(tost.p_superiority <= 0.05);

    const auto trial = cyber::frontier::make_trial_from_tost(
        "E01", "C_MATCHED", tost, true, true, true);
    check_decision(cyber::frontier::evaluate_frontier_promotion(trial),
                   ArenaStatus::ProdFrontier,
                   "PROMOTED:beat-matched-control-by-sesoi");

    /* A tie is equivalent under TOST but never clears the SESOI. */
    const auto tie = cyber::frontier::matched_control_tost(control, control, 0.05);
    CHECK(tie.valid);
    CHECK(std::abs(tie.effect) < 1e-12);
    CHECK(tie.equivalent);
    CHECK(!tie.clears_sesoi);

    /* Typed NODATA: too few pairs and unpaired lengths. */
    const std::vector<double> one = {1.0};
    CHECK(!cyber::frontier::matched_control_tost(one, one, 0.05).valid);
    const std::vector<double> two = {1.0, 2.0};
    CHECK(!cyber::frontier::matched_control_tost(two, one, 0.05).valid);

    /* An invalid TOST becomes an invalid trial, not a fabricated tie. */
    const auto invalid_trial = cyber::frontier::make_trial_from_tost(
        "E01", "C_MATCHED", cyber::frontier::matched_control_tost(one, one, 0.05),
        true, true, true);
    check_decision(cyber::frontier::evaluate_frontier_promotion(invalid_trial),
                   ArenaStatus::MutateNext, "MUTATE_NEXT:invalid-trial-nodata");
}

/* ------------------------------------------------------------------ */
/* Ansatz lineage and cross-engine portfolio                            */
/* ------------------------------------------------------------------ */

void test_mutation_lineage_round_trips() {
    FrontierArena arena;

    ArenaMutation root;
    root.ansatz_id = "A0";
    root.new_root = true;
    const auto r0 = arena.record_mutation(passing_trial(), root);
    CHECK(r0.recorded);
    CHECK_EQ(r0.generation, 0u);
    CHECK_EQ(arena.ansatz_count(), std::size_t{1});

    /* A variant that ties: MUTATE_NEXT, but lineaged to its source. */
    auto tie = passing_trial();
    tie.effect_vs_control = 0.0;
    tie.tost_p_value = 0.5;
    ArenaMutation child;
    child.ansatz_id = "A1";
    child.parent_ansatz_id = "A0";
    const auto r1 = arena.record_mutation(tie, child);
    CHECK(r1.recorded);
    CHECK_EQ(r1.generation, 1u);
    CHECK(r1.decision.next_status == ArenaStatus::MutateNext);

    ArenaMutation grandchild;
    grandchild.ansatz_id = "A2";
    grandchild.parent_ansatz_id = "A1";
    const auto r2 = arena.record_mutation(tie, grandchild);
    CHECK(r2.recorded);
    CHECK_EQ(r2.generation, 2u);

    /* The receipt carries the actual parent, generation and root flag. */
    const auto& receipt = arena.receipts().back();
    CHECK(receipt.lineage.recorded);
    CHECK_EQ(receipt.lineage.ansatz_id, std::string("A2"));
    CHECK_EQ(receipt.lineage.parent_ansatz_id, std::string("A1"));
    CHECK_EQ(receipt.lineage.generation, 2u);
    CHECK(!receipt.lineage.is_root);
    CHECK(arena.receipts().front().lineage.is_root);

    /* Root -> leaf chain, cycle-free by construction. */
    const auto lineage = arena.lineage_of("A2");
    CHECK(lineage.ok());
    CHECK_EQ(lineage.chain.size(), std::size_t{3});
    CHECK_EQ(lineage.chain.front(), std::string("A0"));
    CHECK_EQ(lineage.chain[1], std::string("A1"));
    CHECK_EQ(lineage.chain.back(), std::string("A2"));

    /* The lineage is covered by the content address: a v2 receipt never
     * equals the v1 hash of the same trial + decision. */
    CHECK(receipt.receipt_sha256 !=
          cyber::frontier::compute_receipt_sha256(tie, r2.decision));
    const std::string json = receipt.to_json();
    CHECK(json.find("\"schema\":\"cyber.frontier_arena.receipt.v2\"") !=
          std::string::npos);
    CHECK(json.find("\"parent_ansatz_id\":\"A1\"") != std::string::npos);
    CHECK(json.find("\"generation\":2") != std::string::npos);
    CHECK(json.find("\"is_root\":false") != std::string::npos);
}

void test_mutation_missing_parent_is_typed() {
    FrontierArena arena;
    ArenaMutation orphan;
    orphan.ansatz_id = "B1";
    auto out = arena.record_mutation(passing_trial(), orphan);
    CHECK(!out.recorded);
    CHECK_EQ(out.nodata, std::string("NODATA:mutate-parent-absent"));
    CHECK_EQ(arena.receipts().size(), std::size_t{0});
    CHECK_EQ(arena.ansatz_count(), std::size_t{0});
    CHECK(arena.find_ansatz("B1") == nullptr); /* never a fake root */

    /* An unknown parent is the same typed absence. */
    orphan.parent_ansatz_id = "GHOST";
    out = arena.record_mutation(passing_trial(), orphan);
    CHECK(!out.recorded);
    CHECK_EQ(out.nodata, std::string("NODATA:mutate-parent-absent"));
    CHECK_EQ(arena.ansatz_count(), std::size_t{0});

    /* A contradictory explicit root is refused, not silently re-parented. */
    ArenaMutation bad_root;
    bad_root.ansatz_id = "B2";
    bad_root.parent_ansatz_id = "GHOST";
    bad_root.new_root = true;
    out = arena.record_mutation(passing_trial(), bad_root);
    CHECK(!out.recorded);
    CHECK_EQ(out.nodata, std::string("NODATA:new-root-with-parent"));

    /* One registration per ansatz id. */
    ArenaMutation root;
    root.ansatz_id = "B0";
    root.new_root = true;
    CHECK(arena.record_mutation(passing_trial(), root).recorded);
    out = arena.record_mutation(passing_trial(), root);
    CHECK(!out.recorded);
    CHECK_EQ(out.nodata, std::string("NODATA:ansatz-already-registered"));
}

void test_lineage_cycle_refused() {
    std::vector<AnsatzNode> nodes(2);
    nodes[0].ansatz_id = "X";
    nodes[0].parent_ansatz_id = "Y";
    nodes[1].ansatz_id = "Y";
    nodes[1].parent_ansatz_id = "X";
    const auto cycle = resolve_ansatz_lineage(nodes, "X");
    CHECK(!cycle.ok());
    CHECK_EQ(cycle.nodata, std::string("NODATA:lineage-cycle"));
    CHECK(cycle.chain.empty());

    nodes[0].parent_ansatz_id = "X"; /* self-parent */
    CHECK_EQ(resolve_ansatz_lineage(nodes, "X").nodata,
             std::string("NODATA:lineage-cycle"));

    /* Dangling parent: typed absent, not a root. */
    nodes[0].parent_ansatz_id = "MISSING";
    CHECK_EQ(resolve_ansatz_lineage(nodes, "X").nodata,
             std::string("NODATA:mutate-parent-absent"));
}

void test_pre_lineage_receipt_is_parent_absent_not_root() {
    FrontierArena arena;
    arena.record_trial(passing_trial()); /* the pre-lineage path */
    CHECK(!arena.receipts()[0].lineage.recorded);
    CHECK(arena.receipts()[0].canonical_payload().find(
              "cyber.frontier_arena.receipt.v1") != std::string::npos);
    CHECK_EQ(arena.ansatz_count(), std::size_t{0});

    /* Portfolio reports typed absence instead of inventing a root. */
    const auto rows = arena.portfolio();
    CHECK_EQ(rows.size(), std::size_t{1});
    CHECK_EQ(rows[0].champion_ansatz,
             std::string("NODATA:no-ansatz-lineage"));
    CHECK_EQ(rows[0].best_effect, std::string("0.12"));

    /* A node recorded with an absent parent is never promoted to root. */
    std::vector<AnsatzNode> nodes(1);
    nodes[0].ansatz_id = "P";
    const auto lineage = resolve_ansatz_lineage(nodes, "P");
    CHECK(!lineage.ok());
    CHECK_EQ(lineage.nodata, std::string("NODATA:mutate-parent-absent"));
    CHECK(lineage.chain.empty());
}

void test_portfolio_matches_receipts() {
    FrontierArena arena;

    /* E01: one promotion (0.12), one tie (0.0). */
    arena.record_trial(passing_trial());
    auto tie = passing_trial();
    tie.effect_vs_control = 0.0;
    tie.tost_p_value = 0.5;
    arena.record_trial(tie);

    /* E02: one lineaged trial with a bigger effect but a failed oracle. */
    auto failed = passing_trial();
    failed.engine_id = "E02";
    failed.matched_control_id = "C_E02";
    failed.effect_vs_control = 0.3;
    failed.scalar_oracle_ok = false;
    ArenaMutation mutation;
    mutation.ansatz_id = "A0";
    mutation.new_root = true;
    CHECK(arena.record_mutation(failed, mutation).recorded);

    /* E03: a receipt with a non-finite effect is typed NODATA. */
    auto nan_trial = passing_trial();
    nan_trial.engine_id = "E03";
    nan_trial.effect_vs_control = std::nan("");
    arena.record_trial(nan_trial);

    const auto rows = arena.portfolio();
    CHECK_EQ(rows.size(), std::size_t{3});
    CHECK_EQ(arena.receipts().size(), std::size_t{4});

    std::size_t kept = 0;
    std::size_t rejected = 0;
    for (const auto& row : rows) {
        kept += row.kept;
        rejected += row.rejected;
    }
    CHECK_EQ(kept, std::size_t{1});
    CHECK_EQ(rejected, std::size_t{3});
    CHECK_EQ(kept + rejected, arena.receipts().size());

    CHECK_EQ(rows[0].engine_id, std::string("E01"));
    CHECK_EQ(rows[0].trials, std::size_t{2});
    CHECK_EQ(rows[0].kept, std::size_t{1});
    CHECK_EQ(rows[0].rejected, std::size_t{1});
    CHECK_EQ(rows[0].lineaged, std::size_t{0});
    CHECK(std::abs(std::stod(rows[0].best_effect) - 0.12) < 1e-12);
    CHECK_EQ(rows[0].champion_ansatz,
             std::string("NODATA:no-ansatz-lineage"));
    CHECK_EQ(rows[0].matched_control, std::string("C_HYSTERETIC"));

    CHECK_EQ(rows[1].engine_id, std::string("E02"));
    CHECK_EQ(rows[1].trials, std::size_t{1});
    CHECK_EQ(rows[1].kept, std::size_t{0});
    CHECK_EQ(rows[1].rejected, std::size_t{1});
    CHECK_EQ(rows[1].lineaged, std::size_t{1});
    CHECK(std::abs(std::stod(rows[1].best_effect) - 0.3) < 1e-12);
    CHECK_EQ(rows[1].champion_ansatz, std::string("A0"));
    CHECK_EQ(rows[1].matched_control, std::string("C_E02"));

    CHECK_EQ(rows[2].engine_id, std::string("E03"));
    CHECK_EQ(rows[2].best_effect, std::string("NODATA:no-finite-effect"));
    CHECK_EQ(rows[2].champion_ansatz,
             std::string("NODATA:no-ansatz-lineage"));

    const std::string json = arena.portfolio_json();
    CHECK(json.find("\"derived_from\":\"receipts-only\"") != std::string::npos);
    CHECK(json.find("\"engine_id\":\"E01\"") != std::string::npos);
    CHECK(json.find("\"champion_ansatz\":\"A0\"") != std::string::npos);
    CHECK(json.find("\"ansatz_nodes\":1") != std::string::npos);
}

void test_lineage_depth_is_bounded() {
    FrontierArena arena;
    ArenaMutation root;
    root.ansatz_id = "D0";
    root.new_root = true;
    CHECK(arena.record_mutation(passing_trial(), root).recorded);

    for (uint32_t i = 1; i <= kMaxLineageDepth; ++i) {
        ArenaMutation next;
        next.ansatz_id = "D" + std::to_string(i);
        next.parent_ansatz_id = "D" + std::to_string(i - 1);
        const auto out = arena.record_mutation(passing_trial(), next);
        CHECK(out.recorded);
        CHECK_EQ(out.generation, i);
    }

    ArenaMutation too_deep;
    too_deep.ansatz_id = "D_OVER";
    too_deep.parent_ansatz_id = "D" + std::to_string(kMaxLineageDepth);
    const auto refused = arena.record_mutation(passing_trial(), too_deep);
    CHECK(!refused.recorded);
    CHECK_EQ(refused.nodata, std::string("NODATA:lineage-depth-exceeded"));

    const auto lineage = arena.lineage_of("D" + std::to_string(kMaxLineageDepth));
    CHECK(lineage.ok());
    CHECK_EQ(lineage.chain.size(),
             static_cast<std::size_t>(kMaxLineageDepth) + 1);
    CHECK_EQ(lineage.chain.front(), std::string("D0"));
}

/* ------------------------------------------------------------------ */
/* Strict receipt loader                                               */
/* ------------------------------------------------------------------ */

std::string export_jsonl(const FrontierArena& arena) {
    std::string out;
    for (const ArenaReceipt& receipt : arena.receipts()) {
        out += receipt.to_json();
        out += '\n';
    }
    return out;
}

std::string export_array(const FrontierArena& arena) {
    std::string out = "[";
    const auto& receipts = arena.receipts();
    for (std::size_t i = 0; i < receipts.size(); ++i) {
        if (i != 0) out += ',';
        out += receipts[i].to_json();
    }
    out += "]";
    return out;
}

ArenaReceiptLineage make_lineage(const std::string& ansatz,
                                 const std::string& parent, uint32_t generation,
                                 bool is_root) {
    ArenaReceiptLineage lineage;
    lineage.recorded = true;
    lineage.ansatz_id = ansatz;
    lineage.parent_ansatz_id = parent;
    lineage.generation = generation;
    lineage.is_root = is_root;
    return lineage;
}

ArenaReceipt make_receipt(const ArenaTrialResult& trial,
                          const ArenaReceiptLineage& lineage) {
    ArenaReceipt receipt;
    receipt.trial = trial;
    receipt.decision = cyber::frontier::evaluate_frontier_promotion(trial);
    receipt.lineage = lineage;
    receipt.receipt_sha256 =
        lineage.recorded
            ? cyber::frontier::compute_lineage_receipt_sha256(
                  trial, receipt.decision, lineage)
            : cyber::frontier::compute_receipt_sha256(trial, receipt.decision);
    return receipt;
}

std::string make_lineage_receipt_json(const std::string& ansatz,
                                     const std::string& parent,
                                     uint32_t generation, bool is_root) {
    return make_receipt(passing_trial(),
                        make_lineage(ansatz, parent, generation, is_root))
        .to_json();
}

bool same_portfolio(const std::vector<cyber::frontier::EnginePortfolio>& a,
                    const std::vector<cyber::frontier::EnginePortfolio>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].engine_id != b[i].engine_id ||
            a[i].trials != b[i].trials || a[i].kept != b[i].kept ||
            a[i].rejected != b[i].rejected ||
            a[i].lineaged != b[i].lineaged ||
            a[i].best_effect != b[i].best_effect ||
            a[i].champion_ansatz != b[i].champion_ansatz ||
            a[i].champion_effect != b[i].champion_effect ||
            a[i].matched_control != b[i].matched_control) {
            return false;
        }
    }
    return true;
}

void test_receipt_loader_round_trips() {
    FrontierArena arena;
    arena.record_trial(passing_trial()); /* v1 promotion */

    auto tie = passing_trial();
    tie.effect_vs_control = 0.0;
    tie.tost_p_value = 0.5;
    arena.record_trial(tie); /* v1 negative */

    ArenaMutation root;
    root.ansatz_id = "A0";
    root.new_root = true;
    CHECK(arena.record_mutation(passing_trial(), root).recorded);

    auto failed = passing_trial();
    failed.engine_id = "E02";
    failed.matched_control_id = "C_E02";
    failed.effect_vs_control = 0.3;
    failed.scalar_oracle_ok = false;
    ArenaMutation child;
    child.ansatz_id = "A1";
    child.parent_ansatz_id = "A0";
    CHECK(arena.record_mutation(failed, child).recorded);

    auto nan_trial = passing_trial();
    nan_trial.engine_id = "E03";
    nan_trial.effect_vs_control = std::nan("");
    arena.record_trial(nan_trial); /* v1 with a typed non-finite effect */

    /* Both wire shapes must rehydrate to the same state. */
    const std::string inputs[2] = {export_array(arena), export_jsonl(arena)};
    for (const std::string& text : inputs) {
        const auto loaded = load_arena_receipts(text);
        CHECK(loaded.ok);
        if (!loaded.ok) {
            std::fprintf(stderr, "  loader refused: %s\n",
                         loaded.nodata.c_str());
            continue;
        }
        CHECK_EQ(loaded.receipts.size(), arena.receipts().size());
        for (std::size_t i = 0;
             i < loaded.receipts.size() && i < arena.receipts().size(); ++i) {
            CHECK_EQ(loaded.receipts[i].receipt_sha256,
                     arena.receipts()[i].receipt_sha256);
            CHECK_EQ(loaded.receipts[i].canonical_payload(),
                     arena.receipts()[i].canonical_payload());
            CHECK_EQ(loaded.receipts[i].lineage.recorded,
                     arena.receipts()[i].lineage.recorded);
            CHECK_EQ(loaded.receipts[i].lineage.ansatz_id,
                     arena.receipts()[i].lineage.ansatz_id);
            CHECK_EQ(loaded.receipts[i].lineage.parent_ansatz_id,
                     arena.receipts()[i].lineage.parent_ansatz_id);
            CHECK_EQ(loaded.receipts[i].lineage.generation,
                     arena.receipts()[i].lineage.generation);
            CHECK_EQ(loaded.receipts[i].lineage.is_root,
                     arena.receipts()[i].lineage.is_root);
        }

        CHECK_EQ(loaded.ansatz_nodes.size(), arena.ansatz_nodes().size());
        for (std::size_t i = 0;
             i < loaded.ansatz_nodes.size() && i < arena.ansatz_nodes().size();
             ++i) {
            CHECK_EQ(loaded.ansatz_nodes[i].ansatz_id,
                     arena.ansatz_nodes()[i].ansatz_id);
            CHECK_EQ(loaded.ansatz_nodes[i].parent_ansatz_id,
                     arena.ansatz_nodes()[i].parent_ansatz_id);
            CHECK_EQ(loaded.ansatz_nodes[i].generation,
                     arena.ansatz_nodes()[i].generation);
            CHECK_EQ(loaded.ansatz_nodes[i].is_root,
                     arena.ansatz_nodes()[i].is_root);
            CHECK_EQ(loaded.ansatz_nodes[i].receipt_index,
                     arena.ansatz_nodes()[i].receipt_index);
        }

        /* Same lineage chains through the same resolver. */
        for (const AnsatzNode& node : arena.ansatz_nodes()) {
            const auto before = arena.lineage_of(node.ansatz_id);
            const auto after = loaded.lineage_of(node.ansatz_id);
            CHECK_EQ(after.ok(), before.ok());
            CHECK_EQ(after.chain, before.chain);
            CHECK_EQ(after.nodata, before.nodata);
        }

        /* Same receipt-derived portfolio. */
        CHECK(same_portfolio(loaded.portfolio(), arena.portfolio()));
    }
}

void test_receipt_loader_refuses_tampered_sha() {
    FrontierArena arena;
    arena.record_trial(passing_trial());
    arena.record_trial(passing_trial());
    std::string text = export_jsonl(arena);

    const std::string needle = "\"receipt_sha256\":\"";
    const std::size_t first = text.find(needle);
    CHECK(first != std::string::npos);
    const std::size_t second = text.find(needle, first + 1);
    CHECK(second != std::string::npos);
    const std::size_t digit = second + needle.size();
    text[digit] = text[digit] == '0' ? '1' : '0';

    const auto loaded = load_arena_receipts(text);
    CHECK(!loaded.ok);
    CHECK_EQ(loaded.index, std::size_t{1});
    CHECK(loaded.nodata.find("receipt-sha-mismatch") != std::string::npos);
    CHECK(loaded.nodata.find("@1") != std::string::npos);
    CHECK(loaded.receipts.empty());
    CHECK(loaded.ansatz_nodes.empty());
}

void test_receipt_loader_v1_is_parent_absent() {
    FrontierArena arena;
    arena.record_trial(passing_trial());
    const auto loaded = load_arena_receipts(export_array(arena));
    CHECK(loaded.ok);
    CHECK_EQ(loaded.receipts.size(), std::size_t{1});
    CHECK(!loaded.receipts[0].lineage.recorded);
    CHECK_EQ(loaded.ansatz_nodes.size(), std::size_t{0});

    /* No node is invented, so nothing resolves to a root. */
    const auto lineage = loaded.lineage_of("A0");
    CHECK(!lineage.ok());
    CHECK_EQ(lineage.nodata, std::string("NODATA:ansatz-unknown"));
    CHECK(lineage.chain.empty());

    const auto rows = loaded.portfolio();
    CHECK_EQ(rows.size(), std::size_t{1});
    CHECK_EQ(rows[0].champion_ansatz,
             std::string("NODATA:no-ansatz-lineage"));
}

void test_receipt_loader_typed_lineage_refusals() {
    /* A cycle: neither node can be a real root->leaf chain. */
    {
        const std::string text =
            "[" + make_lineage_receipt_json("A", "B", 1, false) + "," +
            make_lineage_receipt_json("B", "A", 1, false) + "]";
        const auto loaded = load_arena_receipts(text);
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("lineage-cycle") != std::string::npos);
    }
    /* A dangling parent is typed absent, never re-rooted. */
    {
        const auto loaded = load_arena_receipts(
            "[" + make_lineage_receipt_json("C", "GHOST", 1, false) + "]");
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("mutate-parent-absent") !=
              std::string::npos);
    }
    /* Duplicate ansatz ids. */
    {
        const std::string text =
            "[" + make_lineage_receipt_json("R", "", 0, true) + "," +
            make_lineage_receipt_json("R", "", 0, true) + "]";
        const auto loaded = load_arena_receipts(text);
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("ansatz-already-registered") !=
              std::string::npos);
        CHECK(loaded.nodata.find("@1") != std::string::npos);
    }
    /* Generation must be parent + 1. */
    {
        const std::string text =
            "[" + make_lineage_receipt_json("R", "", 0, true) + "," +
            make_lineage_receipt_json("S", "R", 5, false) + "]";
        const auto loaded = load_arena_receipts(text);
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("lineage-generation-mismatch") !=
              std::string::npos);
    }
    /* Depth over the cap: a 66-node chain (leaf generation 65). */
    {
        std::string text = "[";
        for (uint32_t i = 0; i <= kMaxLineageDepth + 1; ++i) {
            if (i != 0) text += ',';
            if (i == 0) {
                text += make_lineage_receipt_json("D0", "", 0, true);
            } else {
                text += make_lineage_receipt_json(
                    "D" + std::to_string(i), "D" + std::to_string(i - 1), i,
                    false);
            }
        }
        text += "]";
        const auto loaded = load_arena_receipts(text);
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("lineage-depth-exceeded") !=
              std::string::npos);
    }
    /* Registry overflow: one more root than the bounded registry holds. */
    {
        std::string text = "[";
        for (std::size_t i = 0; i <= kMaxAnsatzNodes; ++i) {
            if (i != 0) text += ',';
            text += make_lineage_receipt_json("X" + std::to_string(i), "", 0,
                                             true);
        }
        text += "]";
        const auto loaded = load_arena_receipts(text);
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("ansatz-registry-full") !=
              std::string::npos);
    }
}

void test_receipt_loader_field_strictness() {
    FrontierArena arena;
    arena.record_trial(passing_trial());
    const std::string valid = export_array(arena);

    /* Unknown field. */
    std::string unknown = valid;
    unknown.insert(unknown.find('{') + 1, "\"bogus\":1,");
    auto loaded = load_arena_receipts(unknown);
    CHECK(!loaded.ok);
    CHECK(loaded.nodata.find("receipt-field-unknown:bogus") !=
          std::string::npos);

    /* Wrong type for a known field. */
    std::string bad_type = valid;
    const std::string needle = "\"scalar_oracle_ok\":true";
    const std::size_t at = bad_type.find(needle);
    CHECK(at != std::string::npos);
    bad_type.replace(at, needle.size(), "\"scalar_oracle_ok\":\"yes\"");
    loaded = load_arena_receipts(bad_type);
    CHECK(!loaded.ok);
    CHECK(loaded.nodata.find("receipt-field-type:scalar_oracle_ok") !=
          std::string::npos);

    /* Malformed JSON is a typed parse refusal, not an empty success. */
    loaded = load_arena_receipts("[{\"schema\":");
    CHECK(!loaded.ok);
    CHECK(loaded.nodata.find("receipt-json-invalid") != std::string::npos);

    /* Missing required field. */
    std::string missing = valid;
    const std::string reason = ",\"reason\":\"PROMOTED:beat-matched-control-by-sesoi\"";
    const std::size_t reason_at = missing.find(reason);
    CHECK(reason_at != std::string::npos);
    missing.erase(reason_at, reason.size());
    loaded = load_arena_receipts(missing);
    CHECK(!loaded.ok);
    CHECK(loaded.nodata.find("receipt-field-missing:reason") !=
          std::string::npos);
}

void test_receipt_loader_negative_control_forged_sha() {
    /* The declared SHA is correctly recomputed over the payload, but the
     * payload's decision does NOT follow from its trial (a failed oracle can
     * never promote).  A hash check alone would accept it. */
    ArenaReceipt forged;
    forged.trial = passing_trial();
    forged.trial.scalar_oracle_ok = false;
    forged.decision.next_status = ArenaStatus::ProdFrontier;
    forged.decision.reason = "PROMOTED:beat-matched-control-by-sesoi";
    forged.receipt_sha256 = cyber::frontier::compute_receipt_sha256(
        forged.trial, forged.decision);

    /* Sanity: the hash is internally valid for the forged payload. */
    CHECK_EQ(forged.receipt_sha256,
             cyber::core::sha256_hex(forged.canonical_payload()));

    const auto loaded = load_arena_receipts("[" + forged.to_json() + "]");
    CHECK(!loaded.ok);
    CHECK(loaded.nodata.find("receipt-decision-inconsistent") !=
          std::string::npos);
}

/* ------------------------------------------------------------------ */
/* Optional receipt authenticity (operator-key HMAC)                   */
/* ------------------------------------------------------------------ */

/* Throwaway operator key under the test scratch root (outside the repo). */
class KeyFile {
public:
    explicit KeyFile(std::filesystem::path path) : path_(std::move(path)) {}

    void write(const std::string& bytes) const {
        {
            std::ofstream out(path_, std::ios::binary | std::ios::trunc);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        }
        std::error_code ec;
        std::filesystem::permissions(
            path_,
            std::filesystem::perms::owner_read |
                std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace, ec);
    }

    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

/* Sets CYBER_OPERATOR_KEY_FILE for a scope and restores the previous value. */
class KeyEnv {
public:
    explicit KeyEnv(const std::filesystem::path& path) {
        if (const char* prev = std::getenv("CYBER_OPERATOR_KEY_FILE")) {
            had_prev_ = true;
            prev_ = prev;
        }
        ::setenv("CYBER_OPERATOR_KEY_FILE", path.c_str(), 1);
    }
    ~KeyEnv() {
        if (had_prev_) {
            ::setenv("CYBER_OPERATOR_KEY_FILE", prev_.c_str(), 1);
        } else {
            ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        }
    }
    KeyEnv(const KeyEnv&) = delete;
    KeyEnv& operator=(const KeyEnv&) = delete;

private:
    std::string prev_;
    bool had_prev_ = false;
};

/* Sets an arbitrary environment variable for a scope and restores it. */
class ScopedEnv {
public:
    ScopedEnv(const char* name, const std::string& value) : name_(name) {
        if (const char* prev = std::getenv(name)) {
            had_prev_ = true;
            prev_ = prev;
        }
        ::setenv(name, value.c_str(), 1);
    }
    ~ScopedEnv() {
        if (had_prev_) {
            ::setenv(name_.c_str(), prev_.c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    std::string name_;
    std::string prev_;
    bool had_prev_ = false;
};

std::string receipts_jsonl(const std::vector<ArenaReceipt>& receipts) {
    std::string out;
    for (const ArenaReceipt& receipt : receipts) {
        out += receipt.to_json();
        out += '\n';
    }
    return out;
}

std::string receipts_array(const std::vector<ArenaReceipt>& receipts) {
    std::string out = "[";
    for (std::size_t i = 0; i < receipts.size(); ++i) {
        if (i != 0) out += ',';
        out += receipts[i].to_json();
    }
    out += "]";
    return out;
}

std::string read_file_bytes(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in),
                       std::istreambuf_iterator<char>());
}

/* Re-signs a receipt with an explicitly DECLARED host fingerprint (and
 * optional epoch), using the real operator key bytes.  This models a receipt
 * produced on another host with the same operator key: the MAC is valid, but
 * the declared hardware is not this machine. */
ArenaReceipt sign_as_host(const ArenaReceipt& receipt, const std::string& key,
                          const std::string& hw_fingerprint,
                          uint64_t lamport_seq,
                          const std::string& key_epoch = {}) {
    ArenaReceipt out = receipt;
    out.signature.present = true;
    out.signature.key_id = std::string(cyber::auth::kDefaultKeyId);
    out.signature.hw_fingerprint = hw_fingerprint;
    out.signature.lamport_seq = lamport_seq;
    out.signature.key_epoch = key_epoch;
    cyber::auth::SignedEnvelope envelope;
    envelope.key_id = out.signature.key_id;
    envelope.hw_fingerprint = hw_fingerprint;
    envelope.lamport_seq = lamport_seq;
    envelope.canonical_payload = cyber::frontier::receipt_signing_message(
        out.canonical_payload(), key_epoch);
    out.signature.hmac_sha256_hex =
        cyber::core::hmac_sha256_hex(key, cyber::auth::signing_input(envelope));
    return out;
}

/* Removes one member (and its separating comma) from a flat JSON object. */
std::string erase_json_member(const std::string& text, const std::string& key) {
    const std::string needle = ",\"" + key + "\":";
    const std::size_t pos = text.find(needle);
    if (pos == std::string::npos) return text;
    std::size_t end = pos + needle.size();
    if (end < text.size() && text[end] == '"') {
        ++end;
        while (end < text.size() && text[end] != '"') {
            if (text[end] == '\\') ++end;
            ++end;
        }
        if (end < text.size()) ++end;
    } else {
        while (end < text.size() && text[end] != ',' && text[end] != '}') ++end;
    }
    return text.substr(0, pos) + text.substr(end);
}

void test_signed_receipts_authenticate() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));

    FrontierArena arena;
    arena.record_trial(passing_trial()); /* v1 */
    ArenaMutation root;
    root.ansatz_id = "A0";
    root.new_root = true;
    CHECK(arena.record_mutation(passing_trial(), root).recorded); /* v2 */

    std::vector<ArenaReceipt> receipts = arena.receipts();
    KeyEnv env(key.path());
    CHECK(cyber::frontier::sign_receipt(receipts[0], 7).has_value());
    CHECK(cyber::frontier::sign_receipt(receipts[1], 8).has_value());
    /* Signing never changes the content address. */
    CHECK_EQ(receipts[0].receipt_sha256, arena.receipts()[0].receipt_sha256);
    CHECK_EQ(receipts[1].receipt_sha256, arena.receipts()[1].receipt_sha256);
    CHECK(receipts[0].verification ==
          ArenaReceiptVerification::Authenticated);

    const std::string text = receipts_jsonl(receipts);
    const auto loaded = load_arena_receipts(text);
    CHECK(loaded.ok);
    if (!loaded.ok) {
        std::fprintf(stderr, "  loader refused: %s\n", loaded.nodata.c_str());
        return;
    }
    CHECK_EQ(loaded.receipts.size(), std::size_t{2});
    for (const ArenaReceipt& receipt : loaded.receipts) {
        CHECK(receipt.signature.present);
        CHECK_EQ(receipt.signature.key_id,
                 std::string(cyber::auth::kDefaultKeyId));
        CHECK_EQ(receipt.signature.hw_fingerprint,
                 cyber::auth::hardware_fingerprint());
        CHECK(receipt.verification ==
              ArenaReceiptVerification::Authenticated);
        CHECK(receipt.verification_detail.find("VERIFIED") !=
              std::string::npos);
    }
    const auto states = loaded.verification_states();
    CHECK_EQ(states.size(), std::size_t{2});
    CHECK(states[0] == ArenaReceiptVerification::Authenticated);
    CHECK(states[1] == ArenaReceiptVerification::Authenticated);
    CHECK(loaded.all_authenticated());
    record_state("signed(v1+v2)+operator-key", states[0]);

    /* The array shape rehydrates to the same authenticated state. */
    const auto array_loaded = load_arena_receipts(receipts_array(receipts));
    CHECK(array_loaded.ok);
    CHECK(array_loaded.all_authenticated());

    /* A partial envelope is refused, never treated as unsigned. */
    const auto partial =
        load_arena_receipts(erase_json_member(text, "hmac_sha256_hex"));
    CHECK(!partial.ok);
    CHECK(partial.nodata.find("receipt-signature-incomplete") !=
          std::string::npos);
}

void test_unsigned_receipts_load_unverified() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));

    FrontierArena arena;
    arena.record_trial(passing_trial()); /* v1 */
    ArenaMutation root;
    root.ansatz_id = "A0";
    root.new_root = true;
    CHECK(arena.record_mutation(passing_trial(), root).recorded); /* v2 */

    /* Even with a usable key, an unsigned receipt is unverified - never
     * authenticated merely because its content address is valid. */
    KeyEnv env(key.path());
    const auto loaded = load_arena_receipts(export_jsonl(arena));
    CHECK(loaded.ok);
    CHECK_EQ(loaded.receipts.size(), std::size_t{2});
    for (const ArenaReceipt& receipt : loaded.receipts) {
        CHECK(!receipt.signature.present);
        CHECK(receipt.verification ==
              ArenaReceiptVerification::UnverifiedUnsigned);
        CHECK_EQ(receipt.verification_detail,
                 std::string("NODATA:receipt-unverified:unsigned"));
    }
    record_state("unsigned(v1+v2)+operator-key",
                 loaded.receipts[0].verification);
    CHECK(!loaded.all_authenticated());

    /* An empty stream is not vacuously authenticated either. */
    const auto empty = load_arena_receipts("");
    CHECK(empty.ok);
    CHECK(!empty.all_authenticated());
}

void test_signed_receipt_without_key_is_typed() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));

    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    {
        KeyEnv env(key.path());
        CHECK(cyber::frontier::sign_receipt(receipts[0], 3).has_value());
    }

    KeyEnv no_key(scratch.path() / "absent.key");
    const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
    CHECK(loaded.ok);
    CHECK_EQ(loaded.receipts.size(), std::size_t{1});
    CHECK(loaded.receipts[0].signature.present);
    CHECK(loaded.receipts[0].verification ==
          ArenaReceiptVerification::UnverifiedNoKey);
    CHECK_EQ(loaded.receipts[0].verification_detail,
             std::string("NODATA:receipt-unverified:no-key"));
    record_state("signed+no-key", loaded.receipts[0].verification);
    CHECK(!loaded.all_authenticated());
}

void test_signed_receipt_tampered_payload_refused() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));

    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    KeyEnv env(key.path());
    CHECK(cyber::frontier::sign_receipt(receipts[0], 5).has_value());

    /* Forge: change the trial and recompute the content address, keeping the
     * old MAC.  The receipt is internally consistent but no longer the one
     * that was signed. */
    receipts[0].trial.effect_vs_control = 0.2;
    receipts[0].receipt_sha256 =
        cyber::core::sha256_hex(receipts[0].canonical_payload());
    CHECK_EQ(receipts[0].receipt_sha256,
             cyber::core::sha256_hex(receipts[0].canonical_payload()));

    const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
    CHECK(!loaded.ok);
    CHECK(loaded.red);
    CHECK_EQ(loaded.index, std::size_t{0});
    CHECK(loaded.nodata.find("RED:receipt-hmac-tampered") !=
          std::string::npos);
    record_refusal("tampered-payload(fresh-sha)+key", loaded.nodata);
    CHECK(loaded.receipts.empty());

    /* A one-nibble MAC flip is the same RED refusal. */
    receipts[0].signature.hmac_sha256_hex[0] =
        receipts[0].signature.hmac_sha256_hex[0] == '0' ? '1' : '0';
    const auto flipped = load_arena_receipts(receipts_jsonl(receipts));
    CHECK(!flipped.ok);
    CHECK(flipped.red);
    CHECK(flipped.nodata.find("RED:receipt-hmac-tampered") !=
          std::string::npos);
}

void test_signed_receipt_wrong_key_refused() {
    test_support::ScratchRoot scratch;
    const KeyFile key_a(scratch.path() / "operator_a.key");
    const KeyFile key_b(scratch.path() / "operator_b.key");
    key_a.write(std::string(32, 'A'));
    key_b.write(std::string(32, 'B'));

    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    {
        KeyEnv env(key_a.path());
        CHECK(cyber::frontier::sign_receipt(receipts[0], 5).has_value());
    }

    KeyEnv env_b(key_b.path());
    const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
    CHECK(!loaded.ok);
    CHECK(loaded.red);
    CHECK(loaded.nodata.find("RED:receipt-hmac-tampered") !=
          std::string::npos);
    record_refusal("signed-with-key-A+loaded-with-key-B", loaded.nodata);
}

void test_signed_chain_lamport_monotonicity() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());

    FrontierArena arena;
    arena.record_trial(passing_trial());
    auto tie = passing_trial();
    tie.effect_vs_control = 0.0;
    tie.tost_p_value = 0.5;
    arena.record_trial(tie);
    auto nan_trial = passing_trial();
    nan_trial.engine_id = "E03";
    nan_trial.effect_vs_control = std::nan("");
    arena.record_trial(nan_trial);
    const std::vector<ArenaReceipt> base = arena.receipts();
    CHECK_EQ(base.size(), std::size_t{3});

    /* Descending sequence is refused with the exact prior/current values. */
    {
        std::vector<ArenaReceipt> receipts = base;
        CHECK(cyber::frontier::sign_receipt(receipts[0], 9).has_value());
        CHECK(cyber::frontier::sign_receipt(receipts[1], 4).has_value());
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(!loaded.ok);
        CHECK(loaded.red);
        CHECK_EQ(loaded.index, std::size_t{1});
        CHECK(loaded.nodata.find(
                  "receipt-lamport-non-monotonic:prev=9:current=4") !=
              std::string::npos);
        CHECK(loaded.nodata.find("@1") != std::string::npos);
        record_refusal("lamport-descending(9->4)", loaded.nodata);
    }
    /* Equal sequence on two different receipts is non-monotonic, not a
     * duplicate. */
    {
        std::vector<ArenaReceipt> receipts = base;
        CHECK(cyber::frontier::sign_receipt(receipts[0], 5).has_value());
        CHECK(cyber::frontier::sign_receipt(receipts[1], 5).has_value());
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find(
                  "receipt-lamport-non-monotonic:prev=5:current=5") !=
              std::string::npos);
        record_refusal("lamport-equal-different-receipts", loaded.nodata);
    }
    /* An exact replay (same sequence, same receipt) is named a duplicate. */
    {
        std::vector<ArenaReceipt> receipts = base;
        receipts[1] = receipts[0];
        CHECK(cyber::frontier::sign_receipt(receipts[0], 5).has_value());
        CHECK(cyber::frontier::sign_receipt(receipts[1], 5).has_value());
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("receipt-lamport-duplicate:seq=5") !=
              std::string::npos);
        record_refusal("lamport-exact-replay", loaded.nodata);
    }
    /* An unsigned receipt has an ABSENT sequence: it neither resets the
     * chain to 0 nor advances it. */
    {
        std::vector<ArenaReceipt> receipts = base;
        CHECK(cyber::frontier::sign_receipt(receipts[0], 5).has_value());
        CHECK(cyber::frontier::sign_receipt(receipts[2], 6).has_value());
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(loaded.ok);
        if (loaded.ok) {
            CHECK(loaded.receipts[0].verification ==
                  ArenaReceiptVerification::Authenticated);
            CHECK(loaded.receipts[1].verification ==
                  ArenaReceiptVerification::UnverifiedUnsigned);
            CHECK(loaded.receipts[2].verification ==
                  ArenaReceiptVerification::Authenticated);
            CHECK(!loaded.all_authenticated());
            record_state("signed5,unsigned,signed6 (absent != 0)",
                         loaded.receipts[1].verification);
        }
    }
    /* Sequence 0 is a real sequence, not "absent". */
    {
        std::vector<ArenaReceipt> receipts = base;
        CHECK(cyber::frontier::sign_receipt(receipts[0], 0).has_value());
        CHECK(cyber::frontier::sign_receipt(receipts[1], 1).has_value());
        CHECK(cyber::frontier::sign_receipt(receipts[2], 2).has_value());
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(loaded.ok);
        CHECK(loaded.all_authenticated());
    }
}

void test_forged_consistent_receipt_never_authenticated() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));

    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    {
        KeyEnv env(key.path());
        CHECK(cyber::frontier::sign_receipt(receipts[0], 11).has_value());
    }

    /* Forged yet fully consistent: the payload changed, the SHA was
     * recomputed, the MAC was carried over unchanged. */
    receipts[0].trial.effect_vs_control = 0.2;
    receipts[0].receipt_sha256 =
        cyber::core::sha256_hex(receipts[0].canonical_payload());
    CHECK_EQ(receipts[0].receipt_sha256,
             cyber::core::sha256_hex(receipts[0].canonical_payload()));

    /* Without a key it is accepted AS CONSISTENT, and only that: the
     * verification state is typed absence, never Authentication. */
    {
        KeyEnv no_key(scratch.path() / "absent.key");
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(loaded.ok);
        if (loaded.ok) {
            CHECK(loaded.receipts[0].verification ==
                  ArenaReceiptVerification::UnverifiedNoKey);
            CHECK(!loaded.all_authenticated());
            record_state("forged-consistent+no-key",
                         loaded.receipts[0].verification);
        }
    }
    /* With the key it is refused: consistency is not authenticity. */
    {
        KeyEnv env(key.path());
        const auto loaded = load_arena_receipts(receipts_jsonl(receipts));
        CHECK(!loaded.ok);
        CHECK(loaded.red);
        CHECK(loaded.nodata.find("RED:receipt-hmac-tampered") !=
              std::string::npos);
        record_refusal("forged-consistent+key", loaded.nodata);
    }
}

void test_hardware_binding_strict_by_option() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());
    const std::string key_bytes = read_file_bytes(key.path());
    CHECK_EQ(key_bytes, std::string(32, 'A'));
    const std::string local = cyber::auth::hardware_fingerprint();

    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    CHECK(cyber::frontier::sign_receipt(receipts[0], 7).has_value());
    /* Locally signed: the comparison is measured, not assumed. */
    CHECK_EQ(receipts[0].hardware_bound, std::string("true"));
    {
        ArenaLoadOptions strict;
        strict.require_hardware_binding = true;
        const auto loaded =
            load_arena_receipts(receipts_jsonl(receipts), strict);
        CHECK(loaded.ok);
        if (loaded.ok) {
            CHECK(loaded.receipts[0].verification ==
                  ArenaReceiptVerification::Authenticated);
            CHECK_EQ(loaded.receipts[0].hardware_bound, std::string("true"));
        }
    }

    /* Cross-host receipt: same operator key, valid MAC, DECLARED hardware is
     * another machine.  Negative control: before the strict option it loads as
     * Authenticated, with hardware_bound reported as false (never claimed). */
    const std::string other_hw(64, 'b');
    CHECK(other_hw != local);
    const ArenaReceipt cross = sign_as_host(receipts[0], key_bytes, other_hw, 8);
    const auto portable = load_arena_receipts(receipts_jsonl({cross}));
    CHECK(portable.ok);
    if (portable.ok) {
        CHECK(portable.receipts[0].verification ==
              ArenaReceiptVerification::Authenticated);
        CHECK_EQ(portable.receipts[0].hardware_bound, std::string("false"));
        record_state("cross-host, portable default (hw_bound=false)",
                     portable.receipts[0].verification);
    }

    ArenaLoadOptions strict;
    strict.require_hardware_binding = true;
    const auto refused = load_arena_receipts(receipts_jsonl({cross}), strict);
    CHECK(!refused.ok);
    CHECK(refused.red);
    CHECK(refused.nodata.find("RED:receipt-hardware-mismatch:") !=
          std::string::npos);
    CHECK(refused.nodata.find(other_hw + "!=" + local) != std::string::npos);
    CHECK(refused.receipts.empty());
    record_refusal("cross-host + strict hardware binding", refused.nodata);

    /* No key: nothing is authenticated, so binding is typed absence - the
     * strict option must never manufacture a bound claim.  It still fails
     * closed on a declared cross-host receipt. */
    {
        KeyEnv no_key(scratch.path() / "absent.key");
        const auto portable_no_key =
            load_arena_receipts(receipts_jsonl({cross}));
        CHECK(portable_no_key.ok);
        if (portable_no_key.ok) {
            CHECK(portable_no_key.receipts[0].verification ==
                  ArenaReceiptVerification::UnverifiedNoKey);
            CHECK_EQ(portable_no_key.receipts[0].hardware_bound,
                     std::string("NODATA:no-key"));
        }
        const auto strict_no_key =
            load_arena_receipts(receipts_jsonl({cross}), strict);
        CHECK(!strict_no_key.ok);
        CHECK(strict_no_key.red);
        CHECK(strict_no_key.nodata.find("RED:receipt-hardware-mismatch:") !=
              std::string::npos);
    }
}

void test_key_epoch_rotation() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());

    FrontierArena arena;
    arena.record_trial(passing_trial());

    std::vector<ArenaReceipt> receipts = arena.receipts();
    CHECK(cyber::frontier::sign_receipt(receipts[0], 9, "2026-Q1")
              .has_value());
    CHECK_EQ(receipts[0].signature.key_epoch, std::string("2026-Q1"));
    CHECK(receipts[0].to_json().find("\"key_epoch\":\"2026-Q1\"") !=
          std::string::npos);

    /* The epoch is MAC-bound: stripping it invalidates the signature rather
     * than silently downgrading to a pre-epoch receipt. */
    const auto stripped = load_arena_receipts(
        erase_json_member(receipts_jsonl(receipts), "key_epoch"));
    CHECK(!stripped.ok);
    CHECK(stripped.red);
    CHECK(stripped.nodata.find("RED:receipt-hmac-tampered") !=
          std::string::npos);
    record_refusal("epoch stripped from signed receipt", stripped.nodata);

    /* Default: the epoch is carried but no rotation policy is applied. */
    const auto plain = load_arena_receipts(receipts_jsonl(receipts));
    CHECK(plain.ok);
    if (plain.ok) {
        CHECK(plain.all_authenticated());
        CHECK_EQ(plain.receipts[0].signature.key_epoch,
                 std::string("2026-Q1"));
    }

    ArenaLoadOptions matching;
    matching.expected_key_epoch = std::string("2026-Q1");
    CHECK(load_arena_receipts(receipts_jsonl(receipts), matching).ok);

    ArenaLoadOptions rotated;
    rotated.expected_key_epoch = std::string("2026-Q2");
    const auto mismatch = load_arena_receipts(receipts_jsonl(receipts), rotated);
    CHECK(!mismatch.ok);
    CHECK(mismatch.red);
    CHECK(mismatch.nodata.find(
              "receipt-key-epoch-mismatch:expected=2026-Q2:actual=2026-Q1") !=
          std::string::npos);
    record_refusal("expected epoch 2026-Q2 vs receipt 2026-Q1",
                   mismatch.nodata);

    /* A pre-epoch signature is ABSENT, not epoch 0: even expecting "0" is a
     * typed absence refusal, never a match. */
    std::vector<ArenaReceipt> pre_epoch = arena.receipts();
    CHECK(cyber::frontier::sign_receipt(pre_epoch[0], 9).has_value());
    CHECK(pre_epoch[0].signature.key_epoch.empty());
    CHECK(pre_epoch[0].to_json().find("key_epoch") == std::string::npos);

    const auto absent =
        load_arena_receipts(receipts_jsonl(pre_epoch), matching);
    CHECK(!absent.ok);
    CHECK(absent.red);
    CHECK(absent.nodata.find("receipt-key-epoch-absent:expected=2026-Q1") !=
          std::string::npos);
    record_refusal("expected epoch vs absent epoch", absent.nodata);

    ArenaLoadOptions expecting_zero;
    expecting_zero.expected_key_epoch = std::string("0");
    const auto absent_zero =
        load_arena_receipts(receipts_jsonl(pre_epoch), expecting_zero);
    CHECK(!absent_zero.ok);
    CHECK(absent_zero.nodata.find("receipt-key-epoch-absent:expected=0") !=
          std::string::npos);
}

/* ------------------------------------------------------------------ */
/* Key-epoch registry: rotation, retirement, revocation                 */
/* ------------------------------------------------------------------ */

KeyEpochEntry epoch_entry(const std::string& key_id, const std::string& epoch,
                          KeyEpochState state,
                          std::optional<int64_t> not_before = std::nullopt,
                          std::optional<int64_t> not_after = std::nullopt) {
    KeyEpochEntry entry;
    entry.key_id = key_id;
    entry.epoch = epoch;
    entry.state = state;
    entry.not_before = not_before;
    entry.not_after = not_after;
    entry.note = "lane-b209";
    return entry;
}

/* Serializes a registry through the public append-only API, so the test text
 * is produced exactly the way the product would persist it. */
std::string registry_text(std::initializer_list<KeyEpochEntry> entries) {
    KeyEpochRegistry registry;
    for (const KeyEpochEntry& entry : entries) {
        const auto appended = registry.append(entry);
        CHECK(appended.has_value());
        if (!appended) {
            std::fprintf(stderr, "  registry append refused: %s\n",
                         appended.error().c_str());
        }
    }
    return registry.serialize();
}

void test_key_epoch_registry() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());

    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    CHECK(cyber::frontier::sign_receipt(receipts[0], 9, "2026-Q1")
              .has_value());
    const std::string text = receipts_jsonl(receipts);
    const std::string key_id(cyber::auth::kDefaultKeyId);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));

    const std::filesystem::path path = scratch.path() / "key_epochs.tsv";
    auto write_registry = [&](const std::string& body) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << body;
        return path;
    };
    auto load_with = [&](const std::filesystem::path& registry_path,
                         bool strict) {
        ArenaLoadOptions options;
        options.key_epoch_registry_path = registry_path.string();
        options.strict_key_epochs = strict;
        return load_arena_receipts(text, options);
    };

    /* Negative control: without a registry the very same signed receipt
     * verifies, so every refusal below is the registry's contribution. */
    const auto no_registry = load_arena_receipts(text);
    CHECK(no_registry.ok);
    CHECK(no_registry.all_authenticated());

    /* Active current key/epoch: accepted. */
    {
        const auto loaded = load_with(
            write_registry(registry_text({epoch_entry(
                key_id, "2026-Q1", KeyEpochState::Active)})),
            false);
        CHECK(loaded.ok);
        if (loaded.ok) CHECK(loaded.all_authenticated());
    }

    /* Revoked key_id: always refused, even though the receipt's epoch was
     * active before the revocation. */
    {
        const auto loaded = load_with(
            write_registry(registry_text(
                {epoch_entry(key_id, "2026-Q1", KeyEpochState::Active),
                 epoch_entry(key_id, "2026-Q2", KeyEpochState::Revoked)})),
            false);
        CHECK(!loaded.ok);
        CHECK(loaded.red);
        CHECK(loaded.nodata.find("RED:key-revoked") != std::string::npos);
        record_refusal("registry: revoked key", loaded.nodata);
    }

    /* Retired outside its window: refused.  Inside the window: accepted,
     * which proves the window is a real gate, not a blanket refusal. */
    {
        const auto expired = load_with(
            write_registry(registry_text({epoch_entry(
                key_id, "2026-Q1", KeyEpochState::Retired, int64_t{0},
                now - 100)})),
            false);
        CHECK(!expired.ok);
        CHECK(expired.red);
        CHECK(expired.nodata.find("RED:key-retired-window") !=
              std::string::npos);
        record_refusal("registry: retired outside window", expired.nodata);

        const auto in_window = load_with(
            write_registry(registry_text({epoch_entry(
                key_id, "2026-Q1", KeyEpochState::Retired, now - 100,
                now + 3600)})),
            false);
        CHECK(in_window.ok);
        if (in_window.ok) CHECK(in_window.all_authenticated());
    }

    /* Epoch mismatch: the registry's current epoch is newer. */
    {
        const auto loaded = load_with(
            write_registry(registry_text({epoch_entry(
                key_id, "2026-Q2", KeyEpochState::Active)})),
            false);
        CHECK(!loaded.ok);
        CHECK(loaded.red);
        CHECK(loaded.nodata.find("RED:key-epoch-mismatch:key=" + key_id +
                                 ":current=2026-Q2:receipt=2026-Q1") !=
              std::string::npos);
        record_refusal("registry: epoch mismatch", loaded.nodata);
    }

    /* Unknown key_id: typed NODATA by default, RED when strict - never a
     * pass, and never promoted to authenticated. */
    {
        const std::string other = "op-key-not-in-registry";
        const auto typed = load_with(
            write_registry(registry_text(
                {epoch_entry(other, "2026-Q1", KeyEpochState::Active)})),
            false);
        CHECK(!typed.ok);
        CHECK(!typed.red);
        CHECK(typed.nodata.find("NODATA:key-unknown:" + key_id) !=
              std::string::npos);
        record_refusal("registry: unknown key (default)", typed.nodata);

        const auto strict = load_with(
            write_registry(registry_text(
                {epoch_entry(other, "2026-Q1", KeyEpochState::Active)})),
            true);
        CHECK(!strict.ok);
        CHECK(strict.red);
        CHECK(strict.nodata.find("RED:key-unknown:" + key_id) !=
              std::string::npos);
    }

    /* History is append-only and the digest is tamper-evident. */
    {
        KeyEpochRegistry registry;
        CHECK(registry
                  .append(epoch_entry(key_id, "2026-Q1", KeyEpochState::Active))
                  .has_value());
        const std::string first_digest = registry.digest;
        /* A rewrite of the same (key_id, epoch) is a duplicate, not history. */
        CHECK(!registry
                   .append(epoch_entry(key_id, "2026-Q1",
                                       KeyEpochState::Retired))
                   .has_value());
        CHECK(registry
                  .append(epoch_entry(key_id, "2026-Q2", KeyEpochState::Active))
                  .has_value());
        CHECK(registry.digest != first_digest);
        const auto reparsed = parse_key_epoch_registry(registry.serialize());
        CHECK(reparsed.has_value());
        if (reparsed) {
            CHECK_EQ(reparsed->entries.size(), std::size_t{2});
            CHECK_EQ(reparsed->current_epoch(key_id), std::string("2026-Q2"));
            CHECK_EQ(reparsed->digest, registry.digest);
        }
        /* Revocation is terminal: no later entry may resurrect the key. */
        KeyEpochRegistry revoked;
        CHECK(revoked
                  .append(epoch_entry(key_id, "2026-Q1",
                                      KeyEpochState::Revoked))
                  .has_value());
        CHECK(!revoked
                   .append(epoch_entry(key_id, "2026-Q2", KeyEpochState::Active))
                   .has_value());

        /* Tamper: rewrite an entry's note but keep the recorded digest.  A
         * semantic field (state) could be refused by the append-only rules
         * first, which would not prove the digest is doing the work. */
        std::string tampered = registry.serialize();
        const std::size_t pos = tampered.find("lane-b209");
        CHECK(pos != std::string::npos);
        if (pos != std::string::npos) tampered.replace(pos, 9, "lane-b209x");
        const auto refused = parse_key_epoch_registry(tampered);
        CHECK(!refused.has_value());
        if (!refused) {
            CHECK(refused.error().find("RED:key-registry-digest-mismatch") !=
                  std::string::npos);
            record_refusal("registry: tampered entry", refused.error());
        }
        const auto tampered_load = load_with(write_registry(tampered), false);
        CHECK(!tampered_load.ok);
        CHECK(tampered_load.red);

        /* The digest trailer is mandatory: no trailer, no trusted registry. */
        std::string header_only = registry.serialize();
        const std::size_t digest_pos = header_only.find("# digest=");
        CHECK(digest_pos != std::string::npos);
        if (digest_pos != std::string::npos) header_only.erase(digest_pos);
        const auto no_digest = parse_key_epoch_registry(header_only);
        CHECK(!no_digest.has_value());
        if (!no_digest) {
            CHECK(no_digest.error().find("key-registry-digest-absent") !=
                  std::string::npos);
        }
    }

    /* A pre-epoch signature is ABSENT, not a wildcard: a registry that knows
     * the key refuses it. */
    {
        std::vector<ArenaReceipt> pre = arena.receipts();
        CHECK(cyber::frontier::sign_receipt(pre[0], 9).has_value());
        ArenaLoadOptions options;
        options.key_epoch_registry_path =
            write_registry(registry_text(
                               {epoch_entry(key_id, "2026-Q1",
                                            KeyEpochState::Active)}))
                .string();
        const auto loaded = load_arena_receipts(receipts_jsonl(pre), options);
        CHECK(!loaded.ok);
        CHECK(loaded.red);
        CHECK(loaded.nodata.find("RED:key-epoch-absent") != std::string::npos);
    }

    /* A missing registry file is typed, never an empty (permissive) one. */
    {
        ArenaLoadOptions options;
        options.key_epoch_registry_path =
            (scratch.path() / "does-not-exist.tsv").string();
        const auto loaded = load_arena_receipts(text, options);
        CHECK(!loaded.ok);
        CHECK(!loaded.red);
        CHECK(loaded.nodata.find("NODATA:key-registry-unreadable") !=
              std::string::npos);
    }
}

/* ------------------------------------------------------------------ */
/* Key-epoch registry authenticity: the digest alone is not trusted     */
/* ------------------------------------------------------------------ */

void test_key_epoch_registry_authentication() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());
    const std::string key_id(cyber::auth::kDefaultKeyId);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));

    const std::filesystem::path path = scratch.path() / "signed.tsv";
    auto write_registry = [](const std::string& body,
                             const std::filesystem::path& target) {
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        out << body;
        return target;
    };

    /* A signed receipt whose key/epoch the registry can judge. */
    FrontierArena arena;
    arena.record_trial(passing_trial());
    std::vector<ArenaReceipt> receipts = arena.receipts();
    CHECK(cyber::frontier::sign_receipt(receipts[0], 9, "2026-Q1").has_value());
    const std::string receipt_text = receipts_jsonl(receipts);

    KeyEpochRegistry registry;
    CHECK(registry
              .append(epoch_entry(key_id, "2026-Q1", KeyEpochState::Active))
              .has_value());
    CHECK(save_key_epoch_registry(path.string(), registry, 5).has_value());
    const std::string signed_text = read_file_bytes(path);
    CHECK(signed_text.find("# hmac=") != std::string::npos);
    CHECK(signed_text.find("lamport=5") != std::string::npos);

    /* Signed + valid MAC: authentic, and the strict loader accepts it. */
    {
        const auto loaded = load_key_epoch_registry(path.string());
        CHECK(loaded.has_value());
        if (loaded) {
            CHECK(loaded->authenticated());
            CHECK(loaded->auth_detail.find("AUTHENTICATED") !=
                  std::string::npos);
            CHECK_EQ(loaded->signature.lamport_seq, uint64_t{5});
            record_refusal("registry-auth: signed", loaded->auth_detail);
        }
        ArenaLoadOptions options;
        options.key_epoch_registry_path = path.string();
        options.require_authenticated_key_registry = true;
        const auto loaded_receipts =
            load_arena_receipts(receipt_text, options);
        CHECK(loaded_receipts.ok);
        if (loaded_receipts.ok) CHECK(loaded_receipts.all_authenticated());
    }

    /* Tampered entry WITH a recomputed digest: the digest is self-consistent,
     * so only the MAC can catch it. */
    {
        KeyEpochEntry changed =
            epoch_entry(key_id, "2026-Q1", KeyEpochState::Active);
        changed.note = "lane-b209x";
        KeyEpochRegistry rebuilt;
        CHECK(rebuilt.append(changed).has_value());
        const std::string new_digest =
            key_epoch_registry_digest(rebuilt.entries);
        std::string tampered = signed_text;
        const std::size_t note = tampered.find("lane-b209");
        CHECK(note != std::string::npos);
        if (note != std::string::npos) tampered.replace(note, 9, "lane-b209x");
        const std::size_t digest_pos = tampered.find("# digest=");
        CHECK(digest_pos != std::string::npos);
        if (digest_pos != std::string::npos) {
            const std::size_t eol = tampered.find('\n', digest_pos);
            tampered.replace(digest_pos, eol - digest_pos,
                             "# digest=" + new_digest);
        }
        const auto refused = load_key_epoch_registry(
            write_registry(tampered, scratch.path() / "tampered.tsv").string());
        CHECK(!refused.has_value());
        if (!refused) {
            CHECK(refused.error().find("RED:key-registry-hmac-tampered") !=
                  std::string::npos);
            record_refusal("registry-auth: recomputed digest",
                           refused.error());
        }
    }

    /* Wrong operator key: a well-formed MAC that this key cannot verify. */
    {
        const KeyFile other(scratch.path() / "other.key");
        other.write(std::string(32, 'B'));
        KeyEnv other_env(other.path());
        const auto refused = load_key_epoch_registry(path.string());
        CHECK(!refused.has_value());
        if (!refused) {
            CHECK(refused.error().find("RED:key-registry-hmac-tampered") !=
                  std::string::npos);
            record_refusal("registry-auth: wrong key", refused.error());
        }
    }

    /* Unsigned: usable by default but typed unverified, never authentic. */
    const std::filesystem::path unsigned_path =
        write_registry(registry_text({epoch_entry(key_id, "2026-Q1",
                                                  KeyEpochState::Active)}),
                       scratch.path() / "unsigned.tsv");
    {
        const auto loaded = load_key_epoch_registry(unsigned_path.string());
        CHECK(loaded.has_value());
        if (loaded) {
            CHECK(!loaded->authenticated());
            CHECK(loaded->auth == KeyEpochRegistryAuth::Unauthenticated);
            CHECK(loaded->auth_detail.find("unsigned") != std::string::npos);
            record_refusal("registry-auth: unsigned", loaded->auth_detail);
        }
    }

    /* No operator key: typed NODATA, never authentic; strict fails closed. */
    {
        const KeyFile absent(scratch.path() / "absent.key"); /* never written */
        KeyEnv absent_env(absent.path());
        const auto loaded = load_key_epoch_registry(path.string());
        CHECK(loaded.has_value());
        if (loaded) {
            CHECK(!loaded->authenticated());
            CHECK(loaded->auth_detail.find("no-key") != std::string::npos);
            record_refusal("registry-auth: no key", loaded->auth_detail);
        }
        const auto strict = load_key_epoch_registry(path.string(), true);
        CHECK(!strict.has_value());
        if (!strict) {
            CHECK(strict.error().find("no-key") != std::string::npos);
        }
    }

    /* Strict mode refuses an unsigned registry instead of trusting it. */
    {
        const auto strict =
            load_key_epoch_registry(unsigned_path.string(), true);
        CHECK(!strict.has_value());
        if (!strict) {
            CHECK(strict.error().find("key-registry-unauthenticated") !=
                  std::string::npos);
        }
        ArenaLoadOptions options;
        options.key_epoch_registry_path = unsigned_path.string();
        options.require_authenticated_key_registry = true;
        const auto loaded = load_arena_receipts(receipt_text, options);
        CHECK(!loaded.ok);
        CHECK(loaded.nodata.find("key-registry-unauthenticated") !=
              std::string::npos);
    }

    /* Append re-signs the new digest; the reload stays authentic.  A Lamport
     * rollback is refused. */
    {
        const std::filesystem::path append_path =
            scratch.path() / "append.tsv";
        KeyEpochRegistry seed;
        CHECK(seed.append(epoch_entry(key_id, "2026-Q1", KeyEpochState::Active))
                  .has_value());
        CHECK(save_key_epoch_registry(append_path.string(), seed, 11)
                  .has_value());
        const std::string old_digest = seed.digest;
        CHECK(append_key_epoch_entry(
                  append_path.string(),
                  epoch_entry(key_id, "2026-Q2", KeyEpochState::Retired,
                              now - 10, now + 3600),
                  12)
                  .has_value());
        const auto reloaded = load_key_epoch_registry(append_path.string());
        CHECK(reloaded.has_value());
        if (reloaded) {
            CHECK(reloaded->authenticated());
            CHECK_EQ(reloaded->entries.size(), std::size_t{2});
            CHECK_EQ(reloaded->signature.lamport_seq, uint64_t{12});
            CHECK(reloaded->digest != old_digest);
        }
        const auto rollback = append_key_epoch_entry(
            append_path.string(),
            epoch_entry(key_id, "2026-Q3", KeyEpochState::Active), 12);
        CHECK(!rollback.has_value());
        if (!rollback) {
            CHECK(rollback.error().find("lamport-nonmonotonic") !=
                  std::string::npos);
        }
    }

    /* A detached "<path>.sig" carries the same trailer. */
    {
        const std::filesystem::path detached = scratch.path() / "detached.tsv";
        std::string body = signed_text;
        const std::size_t hmac_pos = body.find("# hmac=");
        CHECK(hmac_pos != std::string::npos);
        const std::string sig_line =
            hmac_pos == std::string::npos ? std::string()
                                         : body.substr(hmac_pos);
        if (hmac_pos != std::string::npos) body.erase(hmac_pos);
        write_registry(body, detached);
        {
            std::ofstream sig_out(detached.string() + ".sig",
                                  std::ios::binary | std::ios::trunc);
            sig_out << sig_line;
        }
        const auto loaded = load_key_epoch_registry(detached.string());
        CHECK(loaded.has_value());
        if (loaded) CHECK(loaded->authenticated());
    }
}

/* ------------------------------------------------------------------ */
/* Crash durability and replay anchor for the key-epoch registry       */
/* ------------------------------------------------------------------ */

void test_key_epoch_registry_durability_and_anchor() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());
    const std::string key_id(cyber::auth::kDefaultKeyId);

    const std::filesystem::path path = scratch.path() / "registry.tsv";
    const std::filesystem::path anchor_path = scratch.path() / "anchor.tsv";
    const std::filesystem::path log_path = scratch.path() / "durability.log";

    auto entry = [&](const std::string& epoch, KeyEpochState state) {
        return epoch_entry(key_id, epoch, state);
    };
    auto write_bytes = [](const std::filesystem::path& target,
                          const std::string& bytes) {
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        return target;
    };
    auto log_lines = [&]() {
        std::vector<std::string> lines;
        std::ifstream in(log_path, std::ios::binary);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty()) lines.push_back(line);
        }
        return lines;
    };
    auto index_of = [](const std::vector<std::string>& lines,
                       const std::string& prefix) {
        for (std::size_t i = 0; i < lines.size(); ++i) {
            if (lines[i].rfind(prefix, 0) == 0) return i;
        }
        return std::size_t(-1);
    };

    /* --- Durability: the documented seam records fsync(temp) BEFORE the
     * rename and fsync(directory) AFTER it, on save and on append. --- */
    {
        KeyEpochRegistry registry;
        CHECK(registry.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        std::remove(log_path.c_str());
        {
            ScopedEnv durability_log("CYBER_KEY_EPOCH_DURABILITY_LOG",
                                     log_path.string());
            CHECK(save_key_epoch_registry(path.string(), registry, 3)
                      .has_value());
            CHECK(append_key_epoch_entry(path.string(),
                                         entry("2026-Q2", KeyEpochState::Active),
                                         4)
                      .has_value());
        }
        const std::vector<std::string> lines = log_lines();
        const std::size_t first_fsync_tmp = index_of(lines, "fsync-tmp:");
        const std::size_t first_rename = index_of(lines, "rename:");
        const std::size_t first_fsync_dir = index_of(lines, "fsync-dir:");
        CHECK(first_fsync_tmp != std::size_t(-1));
        CHECK(first_rename != std::size_t(-1));
        CHECK(first_fsync_dir != std::size_t(-1));
        CHECK(first_fsync_tmp < first_rename);
        CHECK(first_rename < first_fsync_dir);
        /* Both the save and the append path ran the full sequence. */
        std::size_t fsync_tmp_count = 0;
        std::size_t fsync_dir_count = 0;
        for (const std::string& line : lines) {
            if (line.rfind("fsync-tmp:", 0) == 0) ++fsync_tmp_count;
            if (line.rfind("fsync-dir:", 0) == 0) ++fsync_dir_count;
        }
        CHECK_EQ(fsync_tmp_count, std::size_t{2});
        CHECK_EQ(fsync_dir_count, std::size_t{2});
        /* No temp file survived the rename. */
        std::error_code ec;
        bool leftover = false;
        for (const auto& de :
             std::filesystem::directory_iterator(scratch.path(), ec)) {
            if (de.path().filename().string().find(".tmp.") !=
                std::string::npos) {
                leftover = true;
            }
        }
        CHECK(!leftover);
    }

    /* A detached .sig, when present, is flushed in the same durability step. */
    {
        KeyEpochRegistry registry;
        CHECK(registry.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        write_bytes(path.string() + ".sig", "hmac=ignored\n");
        std::remove(log_path.c_str());
        {
            ScopedEnv durability_log("CYBER_KEY_EPOCH_DURABILITY_LOG",
                                     log_path.string());
            CHECK(save_key_epoch_registry(path.string(), registry, 6)
                      .has_value());
        }
        const std::vector<std::string> lines = log_lines();
        CHECK(index_of(lines, "fsync-sig:") != std::size_t(-1));
        CHECK(index_of(lines, "fsync-sig:") < index_of(lines, "fsync-dir:"));
        std::remove((path.string() + ".sig").c_str());
    }

    /* --- Replay anchor -------------------------------------------------
     * Persist a signed registry at Lamport 5, keep its exact bytes, then move
     * the registry to Lamport 9 and let the anchor observe that. */
    std::string stale_text;
    std::string fresh_text;
    std::string fresh_digest;
    {
        KeyEpochRegistry old_registry;
        CHECK(old_registry.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        CHECK(save_key_epoch_registry(path.string(), old_registry, 5)
                  .has_value());
        stale_text = read_file_bytes(path);

        KeyEpochRegistry new_registry;
        CHECK(new_registry.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        CHECK(new_registry.append(entry("2026-Q2", KeyEpochState::Active))
                  .has_value());
        CHECK(save_key_epoch_registry(path.string(), new_registry, 9)
                  .has_value());
        fresh_text = read_file_bytes(path);
        fresh_digest = new_registry.digest;

        KeyEpochRegistryLoadOptions options;
        options.anchor_path = anchor_path.string();
        const auto loaded = load_key_epoch_registry(path.string(), options);
        CHECK(loaded.has_value());
        if (loaded) {
            CHECK(loaded->authenticated());
            CHECK(loaded->anchor_state ==
                  KeyEpochRegistryAnchorState::Accepted);
            CHECK_EQ(loaded->anchor_lamport, uint64_t{9});
        }
        const auto persisted = load_key_epoch_registry_anchor(
            anchor_path.string());
        CHECK(persisted.has_value());
        if (persisted) {
            CHECK_EQ(persisted->lamport_seq, uint64_t{9});
            CHECK_EQ(persisted->registry_digest, fresh_digest);
        }
    }

    /* Negative control: WITHOUT an anchor the very same stale file verifies
     * as authentic - so the refusal below is the anchor's contribution. */
    write_bytes(path, stale_text);
    {
        const auto unanchored = load_key_epoch_registry(path.string());
        CHECK(unanchored.has_value());
        if (unanchored) {
            CHECK(unanchored->authenticated());
            CHECK(unanchored->anchor_state ==
                  KeyEpochRegistryAnchorState::Unanchored);
        }
    }

    /* Stale but validly signed: refused against the higher anchor. */
    {
        KeyEpochRegistryLoadOptions options;
        options.anchor_path = anchor_path.string();
        const auto replay = load_key_epoch_registry(path.string(), options);
        CHECK(!replay.has_value());
        if (!replay) {
            CHECK(replay.error().find(
                      "RED:key-registry-replay:lamport=5:anchor=9") !=
                  std::string::npos);
            record_refusal("registry-anchor: stale signed registry",
                           replay.error());
        }
    }

    /* Equal Lamport accepted (and the anchor digest is not rewritten). */
    write_bytes(path, fresh_text);
    {
        KeyEpochRegistryLoadOptions options;
        options.anchor_path = anchor_path.string();
        const auto equal = load_key_epoch_registry(path.string(), options);
        CHECK(equal.has_value());
        if (equal) {
            CHECK(equal->anchor_state ==
                  KeyEpochRegistryAnchorState::Accepted);
            CHECK_EQ(equal->anchor_lamport, uint64_t{9});
        }
        const auto persisted =
            load_key_epoch_registry_anchor(anchor_path.string());
        CHECK(persisted.has_value());
        if (persisted) CHECK_EQ(persisted->lamport_seq, uint64_t{9});
    }

    /* Newer accepted and the anchor advances only after that success. */
    {
        KeyEpochRegistry newer;
        CHECK(newer.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        CHECK(newer.append(entry("2026-Q2", KeyEpochState::Active))
                  .has_value());
        CHECK(newer.append(entry("2026-Q3", KeyEpochState::Active))
                  .has_value());
        CHECK(save_key_epoch_registry(path.string(), newer, 12).has_value());
        KeyEpochRegistryLoadOptions options;
        options.anchor_path = anchor_path.string();
        const auto loaded = load_key_epoch_registry(path.string(), options);
        CHECK(loaded.has_value());
        if (loaded) CHECK_EQ(loaded->signature.lamport_seq, uint64_t{12});
        const auto persisted =
            load_key_epoch_registry_anchor(anchor_path.string());
        CHECK(persisted.has_value());
        if (persisted) {
            CHECK_EQ(persisted->lamport_seq, uint64_t{12});
            CHECK_EQ(persisted->registry_digest, newer.digest);
        }
    }

    /* A write below the anchor is refused instead of undoing the anchor. */
    {
        KeyEpochRegistry lower;
        CHECK(lower.append(entry("2026-Q4", KeyEpochState::Active))
                  .has_value());
        const auto refused =
            save_key_epoch_registry(path.string(), lower, 7,
                                    anchor_path.string());
        CHECK(!refused.has_value());
        if (!refused) {
            CHECK(refused.error().find("RED:key-registry-replay") !=
                  std::string::npos);
        }
    }

    /* Operator-provided floor works with no anchor file at all. */
    {
        KeyEpochRegistryLoadOptions options;
        options.expected_min_lamport = 20;
        write_bytes(path, stale_text);
        const auto refused = load_key_epoch_registry(path.string(), options);
        CHECK(!refused.has_value());
        if (!refused) {
            CHECK(refused.error().find("anchor=20") != std::string::npos);
        }
    }

    /* A malformed anchor is refused, never silently reset to zero (which
     * would re-enable replay). */
    {
        const std::filesystem::path bad = scratch.path() / "bad_anchor.tsv";
        write_bytes(bad, "not-an-anchor\n");
        const auto loaded = load_key_epoch_registry_anchor(bad.string());
        CHECK(!loaded.has_value());
        if (!loaded) {
            CHECK(loaded.error().find("key-registry-anchor-malformed") !=
                  std::string::npos);
        }
    }

    /* The full receipt-load path carries the anchor too. */
    {
        FrontierArena arena;
        arena.record_trial(passing_trial());
        std::vector<ArenaReceipt> receipts = arena.receipts();
        CHECK(cyber::frontier::sign_receipt(receipts[0], 9, "2026-Q1")
                  .has_value());
        ArenaLoadOptions options;
        options.key_epoch_registry_path = path.string();
        options.key_epoch_anchor_path = anchor_path.string();
        write_bytes(path, stale_text);
        const auto loaded =
            load_arena_receipts(receipts_jsonl(receipts), options);
        CHECK(!loaded.ok);
        CHECK(loaded.red);
        CHECK(loaded.nodata.find("RED:key-registry-replay") !=
              std::string::npos);
        record_refusal("registry-anchor: full load path", loaded.nodata);
    }
}

/* Real crash injection: a forked child performs the registry save and is
 * hard-exited at a durability step (CYBER_FAULT_AT), with no cleanup.  The
 * parent then reopens the path and proves it names a COMPLETE old or new
 * registry that still verifies - never a truncated one - and that the anchor
 * is either advanced or safely re-checkable.  This is a process-crash model
 * (the page cache survives), not a power cut: media-loss durability remains
 * NODATA:power-cut-test. */
void test_key_epoch_registry_crash_injection() {
    test_support::ScratchRoot scratch;
    const KeyFile key(scratch.path() / "operator.key");
    key.write(std::string(32, 'A'));
    KeyEnv env(key.path());
    const std::string key_id(cyber::auth::kDefaultKeyId);

    struct Case {
        const char* point;
        bool expect_new; /* false: old survives; true: rename is visible */
    };
    const Case cases[] = {
        {"after-temp", false},
        {"after-fsync-temp", false},
        {"after-rename", true},
        {"after-dir-fsync", true},
    };

    auto entry = [&](const std::string& epoch, KeyEpochState state) {
        return epoch_entry(key_id, epoch, state);
    };

    for (const Case& c : cases) {
        const std::filesystem::path dir = scratch.path() / c.point;
        std::filesystem::create_directories(dir);
        const std::filesystem::path reg_path = dir / "registry.tsv";
        const std::filesystem::path anchor_path = dir / "anchor.tsv";

        /* Old complete state, anchor advanced to 5 by a normal save. */
        KeyEpochRegistry old_registry;
        CHECK(old_registry.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        const std::string old_digest = old_registry.digest;
        CHECK(save_key_epoch_registry(reg_path.string(), old_registry, 5,
                                      anchor_path.string())
                  .has_value());
        {
            const auto a = load_key_epoch_registry_anchor(anchor_path.string());
            CHECK(a.has_value());
            if (a) CHECK_EQ(a->lamport_seq, uint64_t{5});
        }

        /* New state the child will try to persist at Lamport 9. */
        KeyEpochRegistry new_registry;
        CHECK(new_registry.append(entry("2026-Q1", KeyEpochState::Active))
                  .has_value());
        CHECK(new_registry.append(entry("2026-Q2", KeyEpochState::Active))
                  .has_value());
        const std::string new_digest = new_registry.digest;
        CHECK(new_digest != old_digest);

        pid_t pid = -1;
        {
            ScopedEnv fault("CYBER_FAULT_AT", c.point);
            pid = ::fork();
            CHECK(pid >= 0);
            if (pid == 0) {
                /* Child: no destructors, no temp cleanup - a crash. */
                const auto saved = save_key_epoch_registry(
                    reg_path.string(), new_registry, 9, anchor_path.string());
                ::_exit(saved.has_value() ? 0 : 2);
            }
        }

        int status = 0;
        pid_t waited = 0;
        for (int i = 0; i < 500; ++i) {
            waited = ::waitpid(pid, &status, WNOHANG);
            if (waited != 0) break;
            ::usleep(10000);
        }
        if (waited == 0) {
            ::kill(pid, SIGKILL);
            waited = ::waitpid(pid, &status, 0);
        }
        CHECK_EQ(waited, pid);
        CHECK(WIFEXITED(status));
        if (WIFEXITED(status)) CHECK_EQ(WEXITSTATUS(status), 97);

        /* Reopen: must be a complete, authentic old OR new registry. */
        const auto loaded = load_key_epoch_registry(reg_path.string());
        CHECK(loaded.has_value());
        bool is_new = false;
        if (loaded) {
            CHECK(loaded->authenticated());
            if (loaded->digest == old_digest) {
                is_new = false;
                CHECK_EQ(loaded->signature.lamport_seq, uint64_t{5});
            } else if (loaded->digest == new_digest) {
                is_new = true;
                CHECK_EQ(loaded->signature.lamport_seq, uint64_t{9});
            } else {
                CHECK(false && "registry is neither complete old nor new");
            }
        }
        CHECK_EQ(is_new, c.expect_new);

        /* Anchor: never ahead of the registry.  After a crash it is either
         * advanced with the new state or still at the old Lamport and safely
         * re-checkable (the load below accepts and advances it). */
        const auto anchor = load_key_epoch_registry_anchor(anchor_path.string());
        CHECK(anchor.has_value());
        if (anchor) {
            CHECK(anchor->lamport_seq == 5 || anchor->lamport_seq == 9);
            CHECK(anchor->lamport_seq <= 9);
            if (is_new) CHECK_EQ(anchor->lamport_seq, uint64_t{5});
        }
        {
            KeyEpochRegistryLoadOptions options;
            options.anchor_path = anchor_path.string();
            const auto recheck =
                load_key_epoch_registry(reg_path.string(), options);
            CHECK(recheck.has_value());
            if (recheck) {
                CHECK(recheck->anchor_state ==
                      KeyEpochRegistryAnchorState::Accepted);
                CHECK_EQ(recheck->anchor_lamport,
                         is_new ? uint64_t{9} : uint64_t{5});
            }
            const auto advanced =
                load_key_epoch_registry_anchor(anchor_path.string());
            CHECK(advanced.has_value());
            if (advanced) {
                CHECK_EQ(advanced->lamport_seq,
                         is_new ? uint64_t{9} : uint64_t{5});
            }
        }

        /* No leftover temp file may be mistaken for the registry. */
        std::size_t temps = 0;
        std::error_code ec;
        for (const auto& de : std::filesystem::directory_iterator(dir, ec)) {
            const std::string name = de.path().filename().string();
            if (name.find(".tmp.") == std::string::npos) continue;
            ++temps;
            CHECK(de.path() != reg_path);
            /* The temp, when present, is itself complete (never a torn
             * prefix), but it is NOT the registry path. */
            const auto parsed =
                parse_key_epoch_registry(read_file_bytes(de.path()));
            CHECK(parsed.has_value());
            if (parsed) CHECK_EQ(parsed->digest, new_digest);
        }
        CHECK_EQ(temps, c.expect_new ? std::size_t{0} : std::size_t{1});

        g_verification_matrix.emplace_back(
            std::string("crash:") + c.point,
            (is_new ? "NEW(lamport=9)" : "OLD(lamport=5)") +
                std::string(":anchor=") +
                (anchor ? std::to_string(anchor->lamport_seq) : "NODATA") +
                ":recheckable");
    }
}

void test_builtin_tempering_and_planner_registrations() {
    FrontierArena arena;
    const std::size_t added =
        cyber::frontier::register_builtin_frontier_engines(arena);
    CHECK_EQ(added, std::size_t{2});
    CHECK_EQ(cyber::frontier::register_builtin_frontier_engines(arena),
             std::size_t{0}); /* idempotent: duplicate ids refused */
    CHECK(arena.find("E13") != nullptr);
    CHECK(arena.find("B292-A2A3") != nullptr);

    ArenaTrialConfig cfg;
    cfg.seed = 42;
    cfg.sesoi = 0.05;

    const auto t_out = arena.run_registered("E13", cfg);
    CHECK(t_out.ran);
    CHECK_EQ(t_out.nodata, std::string{});
    if (t_out.decision.next_status != ArenaStatus::ProdFrontier) {
        std::fprintf(stderr, "E13 decision: %s (%s)\n",
                     cyber::frontier::arena_status_name(t_out.decision.next_status),
                     t_out.decision.reason.c_str());
    }
    check_decision(t_out.decision, ArenaStatus::ProdFrontier,
                   "PROMOTED:beat-matched-control-by-sesoi");

    const auto p_out = arena.run_registered("B292-A2A3", cfg);
    CHECK(p_out.ran);
    CHECK_EQ(p_out.nodata, std::string{});
    if (p_out.decision.next_status != ArenaStatus::ProdFrontier) {
        std::fprintf(stderr, "B292-A2A3 decision: %s (%s)\n",
                     cyber::frontier::arena_status_name(p_out.decision.next_status),
                     p_out.decision.reason.c_str());
    }
    check_decision(p_out.decision, ArenaStatus::ProdFrontier,
                   "PROMOTED:beat-matched-control-by-sesoi");

    const auto portfolio = arena.portfolio();
    CHECK_EQ(portfolio.size(), std::size_t{2});
}

/* ------------------------------------------------------------------ */
/* Plan 14 engine catalog: every frontier module is registered with     */
/* truthful metadata; an absent capability is typed NODATA, never pass. */
/* ------------------------------------------------------------------ */

void test_frontier_engine_catalog() {
    using namespace cyber::frontier;

    const auto& catalog = frontier_engine_catalog();
    CHECK_EQ(catalog.size(), std::size_t{19});

    /* Every row carries provenance, a classical tag and a control that is
     * either real or an explicit NODATA. */
    for (std::size_t i = 0; i < catalog.size(); ++i) {
        const auto& row = catalog[i];
        CHECK(!row.engine_id.empty());
        CHECK(row.module_header.rfind("cyber/frontier_", 0) == 0);
        CHECK(row.module_header.size() > 4 &&
              row.module_header.substr(row.module_header.size() - 4) == ".hpp");
        CHECK(!row.test_binary.empty());
        CHECK_EQ(row.execution_class, std::string(kClassicalCpuDeterministic));
        CHECK(row.no_quantum_speedup_claimed);
        CHECK(!row.matched_control_id.empty());
        CHECK(!row.sesoi_source.empty());
        CHECK(!row.module_self_check.empty());
        if (row.matched_control_id.rfind("NODATA:", 0) == 0) {
            /* No control means no SESOI and no runnable trial. */
            CHECK(!row.runnable);
            CHECK(!row.sesoi.has_value());
        } else {
            CHECK(row.sesoi.has_value());
        }
        if (!row.runnable) CHECK(row.hooks_nodata.rfind("NODATA:", 0) == 0);
        if (!row.scalar_oracle_available) {
            CHECK(row.scalar_oracle_nodata.rfind("NODATA:", 0) == 0);
        }
        if (!row.null_ablation_available) {
            CHECK(row.null_ablation_nodata.rfind("NODATA:", 0) == 0);
        }
        CHECK(row.runnable);
        CHECK(row.scalar_oracle_available);
        CHECK(row.null_ablation_available);
        CHECK(row.scalar_oracle_nodata.empty());
        CHECK(row.null_ablation_nodata.empty());
        CHECK(row.hooks_nodata.empty());
        for (std::size_t j = 0; j < catalog.size(); ++j) {
            if (i != j) CHECK(catalog[j].engine_id != row.engine_id);
        }
    }

    /* Determinism: two catalog reads serialize byte-identically. */
    std::string first_json;
    for (const auto& row : frontier_engine_catalog()) first_json += row.to_json();
    std::string second_json;
    for (const auto& row : frontier_engine_catalog()) second_json += row.to_json();
    CHECK_EQ(first_json, second_json);

    /* Unknown engine is rejected, never fabricated. */
    CHECK(find_frontier_engine("NOPE") == nullptr);
    const auto unknown = frontier_engine_null_record("NOPE");
    CHECK(!unknown.has_value());
    if (!unknown) {
        CHECK_EQ(unknown.error(), std::string("NODATA:engine-not-in-catalog"));
    }

    /* One deterministic null-result record per non-runnable engine: typed
     * NODATA, all gates false and never a promotion. */
    for (const auto& row : catalog) {
        const auto record = frontier_engine_null_record(row.engine_id);
        if (row.runnable) {
            CHECK(!record.has_value());
            if (!record) {
                CHECK_EQ(record.error(),
                         std::string("NODATA:engine-is-runnable"));
            }
            continue;
        }
        CHECK(record.has_value());
        if (!record) continue;
        CHECK_EQ(record->engine_id, row.engine_id);
        CHECK(record->nodata.rfind("NODATA:", 0) == 0);
        CHECK(record->decision.next_status == ArenaStatus::MutateNext);
        CHECK(record->decision.reason.rfind("PROMOTED", 0) != 0);
        CHECK(!record->trial.scalar_oracle_ok);
        CHECK(!record->trial.null_ablation_ok);
        CHECK(!record->trial.sanitizer_clean);
        CHECK(!std::isfinite(record->trial.effect_vs_control));
        CHECK(!std::isfinite(record->trial.sesoi_threshold));
        CHECK(!std::isfinite(record->trial.tost_p_value));
        const auto again = frontier_engine_null_record(row.engine_id);
        CHECK(again.has_value());
        if (again) CHECK_EQ(again->to_json(), record->to_json());
    }

    /* Static catalog audit: every catalog engine now has real hooks, a
     * matched control, a pre-registered SESOI and independent oracle/null
     * hooks, so the strict audit is genuinely ok (not excused). */
    const FrontierRegistrationReport catalog_report =
        verify_frontier_engine_catalog();
    CHECK_EQ(catalog_report.engines, catalog.size());
    CHECK_EQ(catalog_report.complete, catalog.size());
    CHECK_EQ(catalog_report.metadata_only, std::size_t{0});
    CHECK(catalog_report.ok());
    CHECK(catalog_report.gaps.empty());
    for (const auto& gap : catalog_report.gaps) {
        CHECK(gap.detail.rfind("NODATA:", 0) == 0 ||
              gap.detail.rfind("RED:", 0) == 0);
        CHECK(find_frontier_engine(gap.engine_id) != nullptr);
        CHECK(!gap.field.empty());
    }

    /* Register the whole catalog: 19 engines present, only 3 runnable. */
    FrontierArena arena;
    CHECK_EQ(register_frontier_engine_catalog(arena), std::size_t{19});
    CHECK_EQ(register_frontier_engine_catalog(arena), std::size_t{0});
    CHECK_EQ(arena.engine_ids().size(), std::size_t{19});

    const auto rows = arena.list_registered_engines();
    CHECK_EQ(rows.size(), catalog.size());
    for (std::size_t i = 0; i < rows.size() && i < catalog.size(); ++i) {
        CHECK_EQ(rows[i].engine_id, catalog[i].engine_id);
        CHECK_EQ(rows[i].module_header, catalog[i].module_header);
        CHECK_EQ(rows[i].execution_class, catalog[i].execution_class);
        CHECK_EQ(rows[i].matched_control_id, catalog[i].matched_control_id);
        CHECK_EQ(rows[i].sesoi.has_value(), catalog[i].sesoi.has_value());
        CHECK_EQ(rows[i].sesoi_source, catalog[i].sesoi_source);
        CHECK(rows[i].runnable);
        CHECK(rows[i].scalar_oracle_available);
        CHECK(rows[i].null_ablation_available);
        CHECK_EQ(rows[i].recorded_trials, std::size_t{0});
        CHECK(!rows[i].status.empty());
    }

    const FrontierRegistrationReport arena_report =
        arena.verify_engine_registration();
    CHECK_EQ(arena_report.engines, std::size_t{19});
    CHECK_EQ(arena_report.complete, std::size_t{19});
    CHECK_EQ(arena_report.metadata_only, std::size_t{0});
    CHECK(arena_report.ok());
    CHECK(arena_report.gaps.empty());
    CHECK_EQ(arena_report.to_json(),
             arena.verify_engine_registration().to_json());
    std::printf("  frontier catalog: engines=%zu runnable=%zu gaps=%zu ok=%d\n",
                arena_report.engines, arena_report.complete,
                arena_report.gaps.size(), arena_report.ok() ? 1 : 0);

    /* Running the catalog: every engine executes a real matched-control
     * trial and records a receipt.  The decision is honest either way: a
     * promotion only when the TOST cleared the pre-registered SESOI, a
     * MUTATE_NEXT otherwise. */
    ArenaTrialConfig cfg;
    cfg.seed = 7;
    cfg.sesoi = 0.05;
    for (const auto& row : catalog) {
        const std::size_t before = arena.receipts().size();
        const auto out = arena.run_registered(row.engine_id, cfg);
        CHECK(out.ran);
        CHECK_EQ(out.nodata, std::string{});
        CHECK(out.decision.next_status == ArenaStatus::ProdFrontier ||
              out.decision.next_status == ArenaStatus::MutateNext);
        CHECK_EQ(arena.receipts().size(), before + 1);
        const ArenaReceipt& receipt = arena.receipts().back();
        CHECK_EQ(receipt.trial.engine_id, row.engine_id);
        CHECK_EQ(receipt.trial.matched_control_id, row.matched_control_id);
        CHECK(receipt.trial.scalar_oracle_ok);
        CHECK(receipt.trial.null_ablation_ok);
        CHECK(receipt.trial.classical_only());
        CHECK(std::isfinite(receipt.trial.effect_vs_control));
        CHECK(std::isfinite(receipt.trial.sesoi_threshold));
        CHECK(receipt.trial.sesoi_threshold > 0.0);
        CHECK(std::isfinite(receipt.trial.tost_p_value));
        CHECK(receipt.trial.tost_p_value >= 0.0 &&
              receipt.trial.tost_p_value <= 1.0);
        /* Empty is legal: the shared experiment receipt derives its SESOI
         * kill line.  A present one must be a real pre-registration. */
        CHECK(receipt.trial.kill_line.empty() ||
              receipt.trial.kill_line.rfind("NODATA:", 0) != 0);
    }
    CHECK_EQ(arena.receipts().size(), catalog.size());

    /* Matched-control enforcement: an engine with an unsupported control is
     * typed NODATA and records nothing. */
    {
        const std::size_t before = arena.receipts().size();
        ArenaTrialConfig bad = cfg;
        bad.matched_control_id = "not_a_real_control";
        const auto refused = arena.run_registered("F14-CTQW", bad);
        CHECK(!refused.ran);
        CHECK_EQ(refused.nodata, std::string("NODATA:unsupported-matched-control"));
        bad.matched_control_id = "NODATA:no-matched-control";
        const auto missing = arena.run_registered("F14-CTQW", bad);
        CHECK(!missing.ran);
        CHECK_EQ(missing.nodata, std::string("NODATA:matched-control-missing"));
        CHECK_EQ(arena.receipts().size(), before);
    }

    /* A fully specified single-engine arena verifies ok. */
    FrontierArena complete_arena;
    CHECK(complete_arena.register_engine(make_tempering_arena_hooks()));
    const FrontierRegistrationReport one =
        complete_arena.verify_engine_registration();
    CHECK_EQ(one.engines, std::size_t{1});
    CHECK_EQ(one.complete, std::size_t{1});
    CHECK_EQ(one.metadata_only, std::size_t{0});
    CHECK(one.ok());

    /* Hooks with no provenance are typed gaps, never silently complete. */
    FrontierArena bare_arena;
    CHECK(bare_arena.register_engine(basic_hooks("E-Provenance")));
    const FrontierRegistrationReport bare =
        bare_arena.verify_engine_registration();
    CHECK_EQ(bare.engines, std::size_t{1});
    CHECK_EQ(bare.complete, std::size_t{0});
    CHECK(!bare.ok());
    bool saw_header_gap = false;
    for (const auto& gap : bare.gaps) {
        if (gap.field == "module_header") saw_header_gap = true;
    }
    CHECK(saw_header_gap);

    /* Determinism across two fresh arenas: equal inputs, equal receipts for
     * every engine in the catalog. */
    FrontierArena a;
    FrontierArena b;
    register_frontier_engine_catalog(a);
    register_frontier_engine_catalog(b);
    for (const auto& row : catalog) {
        const auto ra = a.run_registered(row.engine_id, cfg);
        const auto rb = b.run_registered(row.engine_id, cfg);
        CHECK(ra.ran);
        CHECK(rb.ran);
        CHECK_EQ(ra.decision.reason, rb.decision.reason);
        CHECK_EQ(a.receipts().back().receipt_sha256,
                 b.receipts().back().receipt_sha256);
        CHECK_EQ(a.receipts().back().to_json(),
                 b.receipts().back().to_json());
    }

    /* classical_only_tag is the literal honesty tag and tracks the execution
     * class. */
    ArenaTrialResult trial = passing_trial();
    CHECK(trial.classical_only());
    CHECK_EQ(trial.classical_only_tag, std::string(kClassicalOnlyTag));
    trial.execution_class = "quantum_hardware";
    CHECK(!trial.classical_only());
}

} // namespace

int main() {
    test_pass_promotes();
    test_every_failed_gate_mutates();
    test_tie_mutates();
    test_boundaries_are_not_vacuous();
    test_non_classical_tag_rejected();
    test_registry_retains_every_negative_receipt();
    test_same_inputs_same_receipt_sha();
    test_receipt_json_tags();
    test_experiment_receipt_is_unified();
    test_registration_hooks();
    test_non_classical_registration_never_promotes();
    test_matched_control_tost();
    test_mutation_lineage_round_trips();
    test_mutation_missing_parent_is_typed();
    test_lineage_cycle_refused();
    test_pre_lineage_receipt_is_parent_absent_not_root();
    test_portfolio_matches_receipts();
    test_lineage_depth_is_bounded();
    test_receipt_loader_round_trips();
    test_receipt_loader_refuses_tampered_sha();
    test_receipt_loader_v1_is_parent_absent();
    test_receipt_loader_typed_lineage_refusals();
    test_receipt_loader_field_strictness();
    test_receipt_loader_negative_control_forged_sha();
    test_signed_receipts_authenticate();
    test_unsigned_receipts_load_unverified();
    test_signed_receipt_without_key_is_typed();
    test_signed_receipt_tampered_payload_refused();
    test_signed_receipt_wrong_key_refused();
    test_signed_chain_lamport_monotonicity();
    test_forged_consistent_receipt_never_authenticated();
    test_hardware_binding_strict_by_option();
    test_key_epoch_rotation();
    test_key_epoch_registry();
    test_key_epoch_registry_authentication();
    test_key_epoch_registry_durability_and_anchor();
    test_key_epoch_registry_crash_injection();
    test_builtin_tempering_and_planner_registrations();
    test_frontier_engine_catalog();

    std::printf("verification-state matrix:\n");
    for (const auto& [scenario, state] : g_verification_matrix) {
        std::printf("  %-42s -> %s\n", scenario.c_str(), state.c_str());
    }

    if (failures != 0) {
        std::fprintf(stderr, "test_frontier_arena: %d check(s) failed\n",
                     failures);
        return 1;
    }
    std::printf("test_frontier_arena: all checks passed (%ld checks)\n", checks);
    return 0;
}
