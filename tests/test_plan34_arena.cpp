/*
 * Plan 34 / Plan 37 (Work12) FrontierArena registration tests.
 *
 * Verifies the newly registered classical CPU kernels (TSKE, NB-OF,
 * EinSort/TT-MPS, PSL advisory, Kron-Schur, Branching SVGD):
 *   - every hook row has a matched control, pre-registered SESOI, oracle and
 *     null-ablation hooks, and explicit classical/no-quantum tags;
 *   - every registered engine runs a deterministic small-case trial and emits
 *     a well-formed ArenaTrialResult / receipt;
 *   - NB-OF and PSL never override exact H^1 (refusal + OK reflected in the
 *     arena result);
 *   - unsupported/missing engines, missing hooks and unsupported matched
 *     controls return typed NODATA, never a bare pass;
 *   - the legacy catalog / builtin engine counts are unchanged.
 */

#include "cyber/frontier_arena.hpp"

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int failures = 0;
long checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++checks;                                                                \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

#define CHECK_EQ(a, b)                                                           \
    do {                                                                         \
        ++checks;                                                                \
        if ((a) != (b)) {                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__,  \
                         #a, #b);                                                \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

using cyber::frontier::ArenaEngineHooks;
using cyber::frontier::ArenaStatus;
using cyber::frontier::ArenaTrialConfig;
using cyber::frontier::ArenaTrialResult;
using cyber::frontier::FrontierArena;
using cyber::frontier::FrontierRegistrationReport;
using cyber::frontier::kClassicalCpuDeterministic;
using cyber::frontier::kClassicalOnlyTag;
using cyber::frontier::register_frontier_engine_catalog;
using cyber::frontier::register_work12_frontier_engines;
using cyber::frontier::register_plan34_frontier_engines;
using cyber::frontier::register_plan37_svgd_arena_engine;
using cyber::frontier::work12_frontier_arena_hooks;

bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

void test_work12_hooks_metadata() {
    const auto& hooks = work12_frontier_arena_hooks();
    CHECK_EQ(hooks.size(), std::size_t{6});
    const std::vector<std::string> expected_ids{
        "P34-TSKE", "P34-NBOF", "P34-TTMPS",
        "P34-PSL", "P34-KRON-SCHUR", "P37-BSVGD"};
    for (std::size_t i = 0; i < hooks.size() && i < expected_ids.size(); ++i) {
        const ArenaEngineHooks& h = hooks[i];
        CHECK_EQ(h.engine_id, expected_ids[i]);
        CHECK(!h.engine_name.empty());
        CHECK(!h.mathematical_family.empty());
        CHECK(!h.matched_control_id.empty());
        CHECK(!starts_with(h.matched_control_id, "NODATA:"));
        CHECK(!starts_with(h.matched_control_id, "RED:"));
        CHECK(h.sesoi.has_value());
        if (h.sesoi) CHECK(std::isfinite(*h.sesoi) && *h.sesoi > 0.0);
        CHECK(h.execution_class == kClassicalCpuDeterministic);
        CHECK(!h.module_header.empty());
        CHECK(!h.test_binary.empty());
        CHECK(!starts_with(h.test_binary, "NODATA:"));
        CHECK(h.create != nullptr);
        CHECK(h.destroy != nullptr);
        CHECK(h.run_trial != nullptr);
        CHECK(h.scalar_oracle != nullptr);
        CHECK(h.null_ablation != nullptr);
    }
}

void test_work12_registration_and_trials() {
    FrontierArena arena;
    CHECK_EQ(register_work12_frontier_engines(arena), std::size_t{6});
    /* Idempotent: duplicate engine ids are refused. */
    CHECK_EQ(register_work12_frontier_engines(arena), std::size_t{0});
    CHECK_EQ(register_plan34_frontier_engines(arena), std::size_t{0});
    CHECK(!register_plan37_svgd_arena_engine(arena));
    CHECK_EQ(arena.engine_ids().size(), std::size_t{6});

    const FrontierRegistrationReport report =
        arena.verify_engine_registration();
    CHECK_EQ(report.engines, std::size_t{6});
    CHECK_EQ(report.complete, std::size_t{6});
    CHECK_EQ(report.metadata_only, std::size_t{0});
    CHECK(report.gaps.empty());
    CHECK(report.ok());

    ArenaTrialConfig cfg;
    cfg.seed = 20261222;
    cfg.sesoi = 0.05;

    const auto& hooks = work12_frontier_arena_hooks();
    for (const ArenaEngineHooks& h : hooks) {
        const auto before = arena.receipts().size();
        const auto out = arena.run_registered(h.engine_id, cfg);
        CHECK(out.ran);
        CHECK_EQ(out.nodata, std::string{});
        CHECK(!out.decision.reason.empty());
        CHECK(out.decision.next_status == ArenaStatus::ProdFrontier ||
              out.decision.next_status == ArenaStatus::MutateNext);
        CHECK_EQ(arena.receipts().size(), before + 1);
        if (arena.receipts().size() != before + 1) continue;

        const ArenaTrialResult& trial = arena.receipts().back().trial;
        CHECK_EQ(trial.engine_id, h.engine_id);
        CHECK(!trial.matched_control_id.empty());
        CHECK(!starts_with(trial.matched_control_id, "NODATA:"));
        CHECK_EQ(trial.matched_control_id, h.matched_control_id);
        CHECK(trial.scalar_oracle_ok);
        CHECK(trial.null_ablation_ok);
        CHECK(trial.sanitizer_clean);
        CHECK(std::isfinite(trial.effect_vs_control));
        CHECK(std::isfinite(trial.sesoi_threshold));
        CHECK(trial.sesoi_threshold > 0.0);
        CHECK(std::abs(trial.sesoi_threshold - cfg.sesoi) <= 1e-12);
        CHECK(std::isfinite(trial.tost_p_value));
        CHECK(trial.tost_p_value >= 0.0 && trial.tost_p_value <= 1.0);
        CHECK_EQ(trial.execution_class, std::string(kClassicalCpuDeterministic));
        CHECK_EQ(trial.classical_only_tag, std::string(kClassicalOnlyTag));
        CHECK(trial.classical_only());
        CHECK(trial.nodata.empty());
        CHECK(!trial.kill_line.empty());
        CHECK(arena.receipts().back().receipt_sha256.size() == 64);

        if (h.engine_id == "P34-NBOF" || h.engine_id == "P34-PSL") {
            CHECK(trial.subordination.find("REFUSE:sheaf-h1") !=
                  std::string::npos);
            CHECK(trial.subordination.find("OK:exact-h1-zero") !=
                  std::string::npos);
        } else {
            CHECK(trial.subordination.empty());
        }
        std::printf("  %-16s status=%-14s effect=%+.4f p=%.4g%s\n",
                    h.engine_id.c_str(),
                    cyber::frontier::arena_status_name(out.decision.next_status),
                    trial.effect_vs_control, trial.tost_p_value,
                    trial.subordination.empty()
                        ? ""
                        : (" subordination=" + trial.subordination).c_str());
    }
}

void test_work12_determinism() {
    FrontierArena a;
    FrontierArena b;
    CHECK_EQ(register_work12_frontier_engines(a), std::size_t{6});
    CHECK_EQ(register_work12_frontier_engines(b), std::size_t{6});
    ArenaTrialConfig cfg;
    cfg.seed = 99;
    cfg.sesoi = 0.05;
    for (const ArenaEngineHooks& h : work12_frontier_arena_hooks()) {
        const auto ra = a.run_registered(h.engine_id, cfg);
        const auto rb = b.run_registered(h.engine_id, cfg);
        CHECK(ra.ran);
        CHECK(rb.ran);
        CHECK_EQ(ra.decision.reason, rb.decision.reason);
        CHECK_EQ(a.receipts().back().receipt_sha256,
                 b.receipts().back().receipt_sha256);
    }
}

void test_work12_nodata_honesty() {
    FrontierArena arena;
    CHECK_EQ(register_work12_frontier_engines(arena), std::size_t{6});
    ArenaTrialConfig cfg;
    cfg.seed = 7;
    cfg.sesoi = 0.05;
    const auto baseline = arena.receipts().size();

    /* Unsupported matched control: typed NODATA, nothing recorded. */
    for (const ArenaEngineHooks& h : work12_frontier_arena_hooks()) {
        ArenaTrialConfig bad = cfg;
        bad.matched_control_id = "bogus_control";
        const auto out = arena.run_registered(h.engine_id, bad);
        CHECK(!out.ran);
        CHECK_EQ(out.nodata, std::string("NODATA:unsupported-matched-control"));
        CHECK_EQ(arena.receipts().size(), baseline);

        bad.matched_control_id = "NODATA:no-matched-control";
        const auto missing = arena.run_registered(h.engine_id, bad);
        CHECK(!missing.ran);
        CHECK_EQ(missing.nodata, std::string("NODATA:matched-control-missing"));
        CHECK_EQ(arena.receipts().size(), baseline);
    }

    /* Unsupported engine id. */
    const auto unknown = arena.run_registered("P34-NOT-REGISTERED", cfg);
    CHECK(!unknown.ran);
    CHECK_EQ(unknown.nodata, std::string("NODATA:engine-not-registered"));
    CHECK_EQ(arena.receipts().size(), baseline);

    /* Registered hook with a missing run_trial implementation. */
    FrontierArena bare;
    ArenaEngineHooks missing_hooks;
    missing_hooks.engine_id = "W12-MISSING-IMPL";
    missing_hooks.engine_name = "missing implementation";
    missing_hooks.matched_control_id = "some_control";
    missing_hooks.sesoi = 0.05;
    CHECK(bare.register_engine(missing_hooks));
    const auto missing_impl = bare.run_registered("W12-MISSING-IMPL", cfg);
    CHECK(!missing_impl.ran);
    CHECK_EQ(missing_impl.nodata, std::string("NODATA:no-run-trial-hook"));
    CHECK(bare.receipts().empty());

    /* Every catalog engine now has real hooks: running one executes a
     * matched-control trial and records a receipt. */
    FrontierArena catalog_arena;
    CHECK_EQ(register_frontier_engine_catalog(catalog_arena), std::size_t{19});
    const auto meta = catalog_arena.run_registered("F14-WILSON", cfg);
    CHECK(meta.ran);
    CHECK_EQ(meta.nodata, std::string{});
    CHECK_EQ(catalog_arena.receipts().size(), std::size_t{1});
}

void test_legacy_catalog_unchanged() {
    /* The catalog keeps its 19 ids; the 16 former metadata-only rows are now
     * backed by real hooks, so the strict audit is complete. */
    const auto report = cyber::frontier::verify_frontier_engine_catalog();
    CHECK_EQ(report.engines, std::size_t{19});
    CHECK_EQ(report.complete, std::size_t{19});
    CHECK_EQ(report.metadata_only, std::size_t{0});
    CHECK(report.ok());

    FrontierArena builtin;
    CHECK_EQ(cyber::frontier::register_builtin_frontier_engines(builtin),
             std::size_t{2});
    CHECK(builtin.find("E13") != nullptr);
    CHECK(builtin.find("B292-A2A3") != nullptr);
}

} // namespace

int main() {
    test_work12_hooks_metadata();
    test_work12_registration_and_trials();
    test_work12_determinism();
    test_work12_nodata_honesty();
    test_legacy_catalog_unchanged();

    if (failures != 0) {
        std::fprintf(stderr, "test_plan34_arena: %d check(s) failed\n",
                     failures);
        return 1;
    }
    std::printf("test_plan34_arena: all checks passed (%ld checks)\n", checks);
    return 0;
}
