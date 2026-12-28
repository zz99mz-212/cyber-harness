#include "cyber/tournament.hpp"

#include "scratch_root.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using cyber::tour::Hypothesis;
using cyber::tour::HypothesisSource;
using cyber::tour::PrototypeResult;
using cyber::tour::PrototypeSpec;
using cyber::tour::SpawnSpec;
using cyber::tour::Tournament;
using cyber::tour::TournamentConfig;
namespace fs = std::filesystem;

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if (!(cond)) {                                                          \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << msg \
                      << "\n";                                                  \
            return false;                                                       \
        }                                                                       \
    } while (0)

PrototypeSpec fast_spec(const std::string& id, double primary, double secondary,
                        double secondary2) {
    PrototypeSpec sp;
    sp.hyp.id = id;
    sp.hyp.thesis = "thesis-" + id;
    sp.build_and_measure = [primary, secondary, secondary2]() {
        PrototypeResult r;
        r.ok = true;
        r.primary_metric = primary;
        r.secondary_metric = secondary;
        r.secondary_metric2 = secondary2;
        r.artifact_sha = "sha-" + std::to_string(static_cast<int>(primary));
        return r;
    };
    return sp;
}

PrototypeSpec failing_spec(const std::string& id) {
    PrototypeSpec sp;
    sp.hyp.id = id;
    sp.build_and_measure = []() {
        PrototypeResult r;
        r.ok = false;
        r.nodata = "NODATA:fixture-failure";
        return r;
    };
    return sp;
}

PrototypeSpec sleeping_spec(const std::string& id, int ms, double primary) {
    PrototypeSpec sp;
    sp.hyp.id = id;
    sp.build_and_measure = [ms, primary]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        PrototypeResult r;
        r.ok = true;
        r.primary_metric = primary;
        return r;
    };
    return sp;
}

/* A prototype carrying paired replicate samples plus Pareto summary metrics. */
PrototypeSpec sampled_spec(const std::string& id, std::vector<double> samples,
                           double secondary, double secondary2, int sleep_ms = 0) {
    PrototypeSpec sp;
    sp.hyp.id = id;
    sp.hyp.thesis = "thesis-" + id;
    sp.build_and_measure = [id, samples = std::move(samples), secondary, secondary2,
                            sleep_ms]() {
        if (sleep_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        PrototypeResult r;
        r.ok = true;
        r.replicates = samples;
        double sum = 0.0;
        for (double v : samples) sum += v;
        r.primary_metric = samples.empty() ? 0.0 : sum / static_cast<double>(samples.size());
        r.secondary_metric = secondary;
        r.secondary_metric2 = secondary2;
        r.artifact_sha = "sha-" + id;
        return r;
    };
    return sp;
}

/* Eight paired baseline samples (mean exactly 100). */
const std::vector<double>& baseline_samples() {
    static const std::vector<double> v{100.0, 101.0, 99.0, 100.5, 99.5, 100.2, 99.8, 100.0};
    return v;
}

std::vector<double> scaled_samples(const std::vector<double>& v, double factor) {
    std::vector<double> out;
    out.reserve(v.size());
    for (double x : v) out.push_back(x * factor);
    return out;
}

/* Genuine ~8.7% speedup with real (non-zero) variance. */
const std::vector<double>& speedup_samples() {
    static const std::vector<double> v{109.0, 110.5, 106.5, 109.8, 107.2, 110.0, 107.5, 109.5};
    return v;
}

/* Unique per-process, per-call tag for temp dirs, branches and worktrees. */
std::string unique_suffix() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::to_string(::getpid()) + "-" +
           std::to_string(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

/* One per-process scratch root for every temp dir this suite derives. */
fs::path scratch_base() {
    static test_support::ScratchRoot root;
    return root.path();
}

bool write_text(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
    return static_cast<bool>(f);
}

int run_shell(const std::string& cmd) { return std::system(cmd.c_str()); }

void run_test(const char* name, bool (*fn)()) {
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
        ++g_passed;
    } else {
        std::cerr << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

/* Three orthogonal fixtures: throughput wins primary, memory wins secondary. */
bool test_pareto_keeps_both_and_winner_picks_primary() {
    TournamentConfig cfg;
    cfg.max_parallel = 2;
    cfg.min_improvement = 0.02;
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{
        fast_spec("a-baseline", 100.0, 50.0, 20.0),
        fast_spec("b-throughput", 120.0, 40.0, 12.0),
        fast_spec("c-memory", 110.0, 10.0, 15.0),
    };
    const auto results = t.run(specs);
    CHECK(results.size() == 3, "three results expected");
    CHECK(results[0].ok && results[1].ok && results[2].ok, "all prototypes measured");

    const auto front = t.pareto_front();
    CHECK(front.size() == 2, "Pareto keeps throughput and memory, drops baseline");
    CHECK(front[0] == 1 && front[1] == 2, "front is {b-throughput, c-memory}");

    const auto win = t.winner();
    CHECK(win.has_value(), "a winner exists");
    CHECK(*win == 1, "winner is the primary-metric leader");
    CHECK(results[*win].primary_metric == 120.0, "winner primary is 120");
    return true;
}

/* A failing prototype is recorded but never blocks the others. */
bool test_failing_prototype_does_not_block() {
    TournamentConfig cfg;
    cfg.max_parallel = 3;
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{
        fast_spec("a-baseline", 100.0, 50.0, 10.0),
        failing_spec("b-broken"),
        fast_spec("c-good", 130.0, 45.0, 9.0),
    };
    const auto results = t.run(specs);
    CHECK(results.size() == 3, "all three slots present");
    CHECK(!results[1].ok, "broken prototype is not ok");
    CHECK(results[1].nodata == "NODATA:fixture-failure", "typed NODATA preserved");
    CHECK(results[2].ok, "good prototype still ran");

    const auto win = t.winner();
    CHECK(win.has_value() && *win == 2, "winner is the surviving good prototype");
    return true;
}

/* Deadline cancels in-flight work and marks the rest, promptly. */
bool test_deadline_cancels_cleanly() {
    TournamentConfig cfg;
    cfg.max_parallel = 1;
    cfg.deadline_ns = 30'000'000; // 30 ms
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{
        sleeping_spec("a-slow", 200, 10.0),
        sleeping_spec("b-slow", 200, 20.0),
        sleeping_spec("c-slow", 200, 30.0),
    };
    const auto t0 = std::chrono::steady_clock::now();
    const auto results = t.run(specs);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();

    CHECK(results.size() == 3, "all slots present");
    for (const auto& r : results) {
        CHECK(!r.ok, "deadline result is not ok");
        CHECK(r.nodata == "NODATA:deadline", "deadline NODATA reason");
    }
    CHECK(elapsed < 1000, "deadline returned promptly");
    CHECK(t.peak_parallel() <= 1, "concurrency stayed bounded");
    CHECK(!t.winner().has_value(), "no winner after cancellation");
    return true;
}

/* A hung prototype is killed at its per-prototype timeout. */
bool test_prototype_timeout() {
    TournamentConfig cfg;
    cfg.max_parallel = 1;
    cfg.prototype_timeout_ns = 30'000'000; // 30 ms
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{sleeping_spec("a-hang", 300, 99.0)};
    const auto t0 = std::chrono::steady_clock::now();
    const auto results = t.run(specs);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();

    CHECK(results.size() == 1, "one slot");
    CHECK(!results[0].ok, "timed out prototype is not ok");
    CHECK(results[0].nodata == "NODATA:timeout", "timeout NODATA reason");
    CHECK(elapsed < 1000, "timeout returned promptly");
    return true;
}

/* Equal inputs and measurements produce the same receipt. */
bool test_receipt_determinism() {
    TournamentConfig cfg;
    cfg.max_parallel = 2;
    auto build = [] {
        return std::vector<PrototypeSpec>{
            fast_spec("a-baseline", 100.0, 50.0, 10.0),
            fast_spec("b-throughput", 120.0, 40.0, 12.0),
            fast_spec("c-memory", 110.0, 10.0, 15.0),
        };
    };

    Tournament t1(cfg);
    t1.run(build());
    Tournament t2(cfg);
    t2.run(build());

    CHECK(!t1.receipt_sha256().empty(), "receipt exists");
    CHECK(t1.receipt_sha256() == t2.receipt_sha256(), "receipts are deterministic");
    return true;
}

/* Below min_improvement there is no winner -- never the least-bad. */
bool test_no_improvement_returns_no_winner() {
    TournamentConfig cfg;
    cfg.max_parallel = 2;
    cfg.min_improvement = 0.02;
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{
        fast_spec("a-baseline", 100.0, 50.0, 10.0),
        fast_spec("b-marginal", 101.0, 49.0, 9.0),
        fast_spec("c-marginal", 100.5, 48.0, 8.0),
    };
    t.run(specs);
    const auto win = t.winner();
    CHECK(!win.has_value(), "no winner below min_improvement");
    CHECK(t.selection_nodata() == "NODATA:no-improvement", "typed NODATA reason");
    return true;
}

/* Concurrency is bounded by max_parallel and actually reaches it. */
bool test_bounded_concurrency_reaches_limit() {
    TournamentConfig cfg;
    cfg.max_parallel = 3;
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs;
    for (int i = 0; i < 6; ++i) {
        specs.push_back(sleeping_spec("h" + std::to_string(i), 60, 100.0 + i));
    }
    t.run(specs);

    const size_t peak = t.peak_parallel();
    std::cout << "  concurrency: max_parallel=3 peak=" << peak << "\n";
    CHECK(peak <= 3, "never exceeds max_parallel");
    CHECK(peak == 3, "actually reaches max_parallel");
    return true;
}

/* An explicit SpawnSpec (repo + task_id) runs in a U01 shadow worktree: the
 * child sees HEAD content (not the dirty main tree) and lives at the worktree
 * path, and the worktree is disposed afterwards. Legacy source/mechanism are
 * deliberately left empty to prove the structured fields are sufficient. */
bool test_explicit_spawn_spec_runs_in_u01_worktree() {
    const fs::path base = scratch_base() / "l3_5b" / ("wt-" + unique_suffix());
    const fs::path repo = base / "repo";
    fs::create_directories(repo);

    const std::string token = "HEAD-ONLY-" + unique_suffix();
    const std::string task_id = "l3_5b-" + unique_suffix();
    CHECK(run_shell("git init -q '" + repo.string() + "'") == 0, "git init");
    CHECK(run_shell("git -C '" + repo.string() + "' config user.email t@example.invalid") == 0,
          "git config email");
    CHECK(run_shell("git -C '" + repo.string() + "' config user.name tester") == 0,
          "git config name");
    CHECK(write_text(repo / "witness.txt", token + "\n"), "write committed witness");
    CHECK(run_shell("git -C '" + repo.string() + "' add witness.txt && git -C '" + repo.string() +
                    "' commit -q -m base") == 0,
          "git commit");
    /* Dirty main tree: only the worktree checkout can contain `token`. */
    CHECK(write_text(repo / "witness.txt", "DIRTY-MAIN-TREE\n"), "dirty the main tree");

    PrototypeSpec sp;
    sp.hyp.id = "a-worktree";
    sp.hyp.thesis = "explicit SpawnSpec runs in a U01 worktree";
    sp.hyp.origin = HypothesisSource::Worktree;
    SpawnSpec ss;
    ss.repo = repo.string();
    ss.task_id = task_id;
    ss.timeout_ms = 30'000;
    ss.argv = {"/bin/sh", "-c",
               "grep -q '" + token + "' witness.txt && case \"$PWD\" in "
               "/tmp/opencode/worktrees/" + task_id + ") exit 0;; *) exit 9;; esac"};
    sp.hyp.spawn = ss;

    TournamentConfig cfg;
    cfg.max_parallel = 1;
    Tournament t(cfg);
    const auto results = t.run({sp});
    CHECK(results.size() == 1, "one result");
    CHECK(results[0].ok, "explicit SpawnSpec prototype measured ok");
    CHECK(results[0].nodata.empty(), "no NODATA on the worktree run");
    CHECK(!fs::exists(fs::path("/tmp/opencode/worktrees") / task_id),
          "U01 worktree disposed after the run");

    fs::remove_all(base);
    return true;
}

/* An external prototype governed only by SpawnSpec::timeout_ms is SIGKILLed
 * as a process group: the background grandchild never writes its marker. */
bool test_explicit_spawn_spec_timeout_sigkills_process_group() {
    const fs::path scratch = scratch_base() / "l3_5b" / ("kill-" + unique_suffix());
    fs::create_directories(scratch);
    const fs::path survivor = scratch / "survived.marker";

    PrototypeSpec sp;
    sp.hyp.id = "a-hang";
    sp.hyp.origin = HypothesisSource::Process;
    SpawnSpec ss;
    ss.cwd = scratch.string();
    ss.timeout_ms = 60;
    /* The marker is written by a grandchild of the spawned shell: only a
     * process-group kill can stop it. */
    ss.argv = {"/bin/sh", "-c", "(sleep 0.4; : > survived.marker) & wait"};
    sp.hyp.spawn = ss;

    TournamentConfig cfg;
    cfg.max_parallel = 1;
    cfg.prototype_timeout_ns = 0; // the SpawnSpec timeout is the only budget
    Tournament t(cfg);
    const auto t0 = std::chrono::steady_clock::now();
    const auto results = t.run({sp});
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();

    CHECK(results.size() == 1, "one result");
    CHECK(!results[0].ok, "timed-out external prototype is not ok");
    CHECK(results[0].nodata == "NODATA:timeout", "timeout NODATA reason");
    CHECK(elapsed < 1000, "SpawnSpec timeout is honoured promptly");

    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    CHECK(!fs::exists(survivor), "process group was SIGKILLed (grandchild did not survive)");

    int status = 0;
    const pid_t left = ::waitpid(-1, &status, WNOHANG);
    CHECK(left == -1 && errno == ECHILD, "no child process left behind");

    fs::remove_all(scratch);
    return true;
}

/* Legacy callers that only set source/mechanism still spawn unchanged. */
bool test_legacy_source_mechanism_convention_still_spawns() {
    const fs::path scratch = scratch_base() / "l3_5b" / ("legacy-" + unique_suffix());
    fs::create_directories(scratch);

    PrototypeSpec sp;
    sp.hyp.id = "a-legacy";
    sp.hyp.source = "spawn:" + scratch.string();
    sp.hyp.mechanism = "/bin/sh -c 'exit 0'";

    TournamentConfig cfg;
    cfg.max_parallel = 1;
    Tournament t(cfg);
    const auto results = t.run({sp});
    CHECK(results.size() == 1, "one result");
    CHECK(results[0].ok, "legacy spawn convention still works");
    CHECK(results[0].primary_metric == 1.0, "exit 0 maps to primary 1.0");

    fs::remove_all(scratch);
    return true;
}

/* Tied and regressed branches can never produce a winner. */
bool test_tied_and_regressed_branches_yield_no_improvement() {
    TournamentConfig cfg;
    cfg.max_parallel = 3;
    cfg.min_improvement = 0.02;
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{
        fast_spec("a-baseline", 100.0, 50.0, 10.0),
        fast_spec("b-tied", 100.0, 40.0, 9.0),
        fast_spec("c-regressed", 90.0, 30.0, 8.0),
    };
    t.run(specs);
    CHECK(!t.winner().has_value(), "no winner from tied/regressed branches");
    CHECK(t.selection_nodata() == "NODATA:no-improvement", "typed NODATA reason");
    return true;
}

/* (b) Paired TOST: only the genuine speedup is accepted. The no-op and the
 * regressed branch stay on the Pareto front (better secondary metrics) yet are
 * rejected by the statistical gates; the winner is the speedup branch. */
bool test_tost_selects_only_genuine_speedup() {
    TournamentConfig cfg;
    cfg.max_parallel = 4;
    cfg.min_improvement = 0.02; // MDE, relative
    cfg.min_pairs = 4;
    cfg.alpha = 0.05;
    Tournament t(cfg);

    std::vector<PrototypeSpec> specs{
        sampled_spec("a-baseline", baseline_samples(), 50.0, 20.0),
        sampled_spec("b-noop", baseline_samples(), 40.0, 18.0),
        sampled_spec("c-regressed", scaled_samples(baseline_samples(), 0.90), 30.0, 10.0),
        sampled_spec("d-speedup", speedup_samples(), 45.0, 15.0),
    };
    t.run(specs);

    const auto front = t.pareto_front();
    CHECK(front.size() == 3, "noop, regressed and speedup all remain non-dominated");

    const auto win = t.winner();
    const auto& ev = t.selection_evidence();
    CHECK(ev.size() == 4, "evidence aligned with results");
    CHECK(ev[1].verdict == "FAIL:tied", "no-op branch is tied, never a win");
    CHECK(!ev[1].accepted, "no-op branch rejected");
    CHECK(ev[2].verdict == "FAIL:regressed", "regressed branch rejected with its reason");
    CHECK(!ev[2].accepted, "regressed branch rejected");
    CHECK(ev[3].verdict == "PASS" && ev[3].accepted, "speedup branch passes Holm-corrected TOST");
    CHECK(ev[3].p_holm < 0.05, "speedup Holm p is significant");
    CHECK(ev[3].ci_lo > 0.0, "speedup paired CI is clear of 0");
    CHECK(ev[3].mean_delta >= 0.02, "speedup clears the MDE");
    std::cout << "  speedup: pairs=" << ev[3].pairs << " mean=" << ev[3].mean_delta
              << " ci_lo=" << ev[3].ci_lo << " p=" << ev[3].p_value
              << " p_holm=" << ev[3].p_holm << " mde=" << ev[3].detected_mde << "\n";

    CHECK(win.has_value(), "a winner exists");
    CHECK(*win == 3, "winner is the genuine speedup branch");
    return true;
}

/* (b) No branch beats the baseline by the MDE => NODATA:no-improvement. A
 * branch whose mean improvement clears the MDE but whose variance makes the
 * design underpowered is rejected too: a mean is not significance. */
bool test_tost_no_improvement_never_least_bad() {
    TournamentConfig cfg;
    cfg.max_parallel = 4;
    cfg.min_improvement = 0.02;
    cfg.min_pairs = 4;
    cfg.alpha = 0.05;
    Tournament t(cfg);

    /* Marginal mean ~+1.1% (< MDE). */
    const std::vector<double> marginal{101.0, 102.0, 100.5, 101.5, 100.8, 101.2, 100.9, 101.1};
    /* Mean ~+3.5% but sd ~0.14: too noisy for 8 pairs to detect the MDE. */
    const std::vector<double> noisy{116.0, 90.0, 117.0, 91.0, 116.0, 90.0, 117.0, 91.0};

    std::vector<PrototypeSpec> specs{
        sampled_spec("a-baseline", baseline_samples(), 50.0, 20.0),
        sampled_spec("b-noop", baseline_samples(), 40.0, 18.0),
        sampled_spec("c-marginal", marginal, 35.0, 12.0),
        sampled_spec("d-noisy", noisy, 33.0, 11.0),
    };
    t.run(specs);

    const auto win = t.winner();
    const auto& ev = t.selection_evidence();
    CHECK(ev.size() == 4, "evidence aligned with results");
    CHECK(ev[2].verdict == "FAIL:tied", "marginal branch is tied");
    CHECK(ev[3].mean_delta >= 0.02, "noisy branch mean clears the MDE");
    CHECK(ev[3].verdict == "NODATA:insufficient-power", "noisy branch is NODATA, not a pass");
    CHECK(!ev[3].accepted, "noisy branch rejected");

    CHECK(!win.has_value(), "no winner");
    CHECK(t.selection_nodata() == "NODATA:no-improvement", "typed NODATA reason, never least-bad");
    return true;
}

/* (b) Holm must actually control the decision: the same raw p that passes
 * alone is rejected inside a larger family. */
bool test_holm_correction_controls_decisions() {
    auto arm = [](double p) {
        cyber::tour::PairedTost e;
        e.pairs = 8;
        e.mean_delta = 0.05;
        e.ci_lo = 0.01;
        e.powered = true;
        e.p_value = p;
        e.verdict = "PASS";
        return e;
    };

    std::vector<cyber::tour::PairedTost> single{arm(0.02)};
    cyber::tour::holm_adjust_tost(single, 0.02, 0.05);
    CHECK(single[0].p_holm == 0.02, "K=1 leaves the p unchanged");
    CHECK(single[0].accepted, "raw p=0.02 passes alone");

    std::vector<cyber::tour::PairedTost> family(6, arm(0.5));
    family[0] = arm(0.02);
    cyber::tour::holm_adjust_tost(family, 0.02, 0.05);
    CHECK(std::fabs(family[0].p_holm - 0.12) < 1e-12, "K=6 Holm-adjusts 0.02 to 0.12");
    CHECK(!family[0].accepted, "the same branch is rejected after Holm");
    CHECK(family[0].verdict == "FAIL:holm-rejected", "typed rejection reason");

    /* Step-down is monotone: sorted p {0.03, 0.04} => {0.06, 0.06}; the
     * second raw p (0.04 < alpha) is lifted by the running max. */
    std::vector<cyber::tour::PairedTost> two{arm(0.03), arm(0.04)};
    cyber::tour::holm_adjust_tost(two, 0.02, 0.05);
    CHECK(std::fabs(two[0].p_holm - 0.06) < 1e-12, "rank-1 adjusted p");
    CHECK(std::fabs(two[1].p_holm - 0.06) < 1e-12, "running max keeps the family monotone");
    CHECK(!two[0].accepted && !two[1].accepted, "neither survives Holm at alpha=0.05");
    return true;
}

/* (c) Determinism: measurement completion order must not change the winner,
 * the Pareto ordering or the receipt. */
bool test_determinism_independent_of_completion_order() {
    TournamentConfig cfg;
    cfg.max_parallel = 3;
    cfg.min_improvement = 0.02;
    cfg.min_pairs = 4;

    auto build = [](int baseline_sleep_ms, int speedup_sleep_ms) {
        return std::vector<PrototypeSpec>{
            sampled_spec("a-baseline", baseline_samples(), 50.0, 20.0, baseline_sleep_ms),
            sampled_spec("b-speedup", speedup_samples(), 45.0, 15.0, speedup_sleep_ms),
            sampled_spec("c-noop", baseline_samples(), 40.0, 18.0),
        };
    };

    Tournament t1(cfg);
    t1.run(build(40, 1)); // baseline finishes last
    Tournament t2(cfg);
    t2.run(build(1, 40)); // speedup finishes last

    CHECK(t1.winner().has_value() && t1.winner() == t2.winner(), "same winner");
    CHECK(*t1.winner() == 1, "winner is the speedup branch");
    CHECK(t1.pareto_front() == t2.pareto_front(), "same Pareto ordering");
    CHECK(t1.receipt_sha256() == t2.receipt_sha256(), "same receipt hash");
    const auto& e1 = t1.selection_evidence();
    const auto& e2 = t2.selection_evidence();
    CHECK(e1.size() == e2.size(), "same evidence size");
    for (size_t i = 0; i < e1.size(); ++i) {
        CHECK(e1[i].p_holm == e2[i].p_holm, "identical Holm p regardless of completion order");
        CHECK(e1[i].verdict == e2[i].verdict, "identical verdict regardless of completion order");
    }
    return true;
}

/* (d) MAP-Elites: a cell occupant is replaced only on strict grade dominance. */
bool test_map_elites_strict_grade_dominance() {
    using cyber::tour::ArchiveCandidate;
    using cyber::tour::EvidenceGrade;
    using cyber::tour::MapElitesArchive;

    CHECK(cyber::tour::evidence_grade_dominates(EvidenceGrade::ProvedRestricted,
                                                EvidenceGrade::MeasuredCandidate),
          "PROVED_RESTRICTED outranks MEASURED_CANDIDATE");
    CHECK(cyber::tour::evidence_grade_dominates(EvidenceGrade::MeasuredCandidate,
                                                EvidenceGrade::Model),
          "MEASURED_CANDIDATE outranks MODEL");
    CHECK(cyber::tour::evidence_grade_dominates(EvidenceGrade::Model, EvidenceGrade::Nodata),
          "MODEL outranks NODATA");
    CHECK(!cyber::tour::evidence_grade_dominates(EvidenceGrade::MeasuredCandidate,
                                                 EvidenceGrade::MeasuredCandidate),
          "equal grades never dominate");

    MapElitesArchive archive;
    CHECK(archive.offer(ArchiveCandidate{"c1", "cell-A", EvidenceGrade::MeasuredCandidate, 1.0, "sha1"}),
          "first candidate fills an empty cell");
    CHECK(!archive.offer(ArchiveCandidate{"c2", "cell-A", EvidenceGrade::MeasuredCandidate, 999.0, "sha2"}),
          "equal grade never replaces, however large the fitness");
    auto occ = archive.occupant("cell-A");
    CHECK(occ.has_value() && occ->id == "c1", "occupant unchanged after an equal-grade offer");

    CHECK(archive.offer(ArchiveCandidate{"c3", "cell-A", EvidenceGrade::ProvedRestricted, 0.5, "sha3"}),
          "strictly higher grade replaces");
    occ = archive.occupant("cell-A");
    CHECK(occ.has_value() && occ->id == "c3", "occupant promoted");
    CHECK(!archive.offer(ArchiveCandidate{"c4", "cell-A", EvidenceGrade::Model, 1e9, "sha4"}),
          "lower grade never replaces");
    CHECK(!archive.offer(ArchiveCandidate{"c5", "cell-A", EvidenceGrade::Nodata, 1e9, "sha5"}),
          "NODATA never replaces evidence");

    CHECK(archive.offer(ArchiveCandidate{"c6", "cell-B", EvidenceGrade::Nodata, 0.0, "sha6"}),
          "NODATA may record an empty cell (a known dead end)");
    CHECK(!archive.offer(ArchiveCandidate{"c7", "cell-B", EvidenceGrade::Nodata, 5.0, "sha7"}),
          "equal NODATA never replaces");
    CHECK(archive.size() == 2, "two cells");

    const auto all = archive.cells();
    CHECK(all.size() == 2 && all[0].cell == "cell-A" && all[1].cell == "cell-B",
          "cells are returned in deterministic ascending order");
    return true;
}

/* (a) A spam of external workers succeeds while unrelated threads hammer the
 * heap and a mutex. A raw fork() from this multithreaded process could inherit
 * a held lock and deadlock; posix_spawn cannot. */
bool test_spawn_spam_under_multithreaded_load() {
    const fs::path scratch = scratch_base() / "w2_trn" / ("spam-" + unique_suffix());
    fs::create_directories(scratch);

    std::atomic<bool> stop{false};
    std::mutex mu;
    std::vector<std::thread> noise;
    for (int i = 0; i < 4; ++i) {
        noise.emplace_back([&stop, &mu] {
            while (!stop.load(std::memory_order_relaxed)) {
                auto block = std::make_unique<char[]>(4096);
                {
                    std::lock_guard<std::mutex> lk(mu);
                    block[0] = 1;
                }
                std::this_thread::yield();
            }
        });
    }

    TournamentConfig cfg;
    cfg.max_hypotheses = 12;
    cfg.max_parallel = 4;
    cfg.prototype_timeout_ns = 10'000'000'000ULL;
    Tournament t(cfg);
    std::vector<PrototypeSpec> specs;
    for (int i = 0; i < 12; ++i) {
        PrototypeSpec sp;
        sp.hyp.id = std::string("w") + (i < 10 ? "0" : "") + std::to_string(i);
        sp.hyp.origin = HypothesisSource::Process;
        SpawnSpec ss;
        ss.cwd = scratch.string();
        ss.argv = {"/bin/sh", "-c", "sleep 0.02"};
        sp.hyp.spawn = ss;
        specs.push_back(std::move(sp));
    }
    const auto results = t.run(specs);
    const size_t peak = t.peak_parallel();

    stop.store(true, std::memory_order_relaxed);
    for (std::thread& th : noise) th.join();

    std::cout << "  12 spawned workers, max_parallel=4, peak=" << peak << "\n";
    CHECK(results.size() == 12, "every worker has a result slot");
    for (const auto& r : results) CHECK(r.ok, "worker spawned and exited 0");
    CHECK(peak <= 4, "concurrency never exceeds max_parallel");

    fs::remove_all(scratch);
    return true;
}

/* (a) Hung workers are SIGKILLed as process groups; wall time is bounded by
 * the per-prototype timeout (plus one second of scheduler slack), and the
 * grandchildren never write their markers. */
bool test_hang_spam_is_bounded_and_process_group_killed() {
    const fs::path scratch = scratch_base() / "w2_trn" / ("hang-" + unique_suffix());
    fs::create_directories(scratch);

    constexpr int kTimeoutMs = 150;
    TournamentConfig cfg;
    cfg.max_parallel = 2;
    Tournament t(cfg);
    std::vector<PrototypeSpec> specs;
    for (int i = 0; i < 3; ++i) {
        PrototypeSpec sp;
        sp.hyp.id = "hang-" + std::to_string(i);
        sp.hyp.origin = HypothesisSource::Process;
        SpawnSpec ss;
        ss.cwd = scratch.string();
        ss.timeout_ms = kTimeoutMs;
        ss.argv = {"/bin/sh", "-c",
                   "(sleep 0.5; : > survived-" + std::to_string(i) + ".marker) & wait"};
        sp.hyp.spawn = ss;
        specs.push_back(std::move(sp));
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto results = t.run(specs);
    const long long elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count();
    std::cout << "  3 hangs, max_parallel=2, timeout=" << kTimeoutMs << "ms: elapsed=" << elapsed
              << "ms\n";

    CHECK(results.size() == 3, "three slots");
    for (const auto& r : results) {
        CHECK(!r.ok, "hung worker is not ok");
        CHECK(r.nodata == "NODATA:timeout", "typed timeout");
    }
    /* Two waves of kTimeoutMs plus one second of slack. */
    CHECK(elapsed <= 2 * kTimeoutMs + 1000, "bounded wall time");

    std::this_thread::sleep_for(std::chrono::milliseconds(700));
    for (int i = 0; i < 3; ++i) {
        CHECK(!fs::exists(scratch / ("survived-" + std::to_string(i) + ".marker")),
              "process group SIGKILLed: grandchild did not survive");
    }
    int status = 0;
    CHECK(::waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD,
          "no child process left behind");

    fs::remove_all(scratch);
    return true;
}

/* (b) The MAP-Elites archive is fed by run(), persists across rounds, and a
 * NODATA round can never displace a measured alternative. */
bool test_archive_retains_alternatives_across_rounds() {
    using cyber::tour::EvidenceGrade;
    TournamentConfig cfg;
    cfg.max_parallel = 3;
    Tournament t(cfg);

    t.run({fast_spec("a-baseline", 100.0, 50.0, 10.0),
           fast_spec("b-throughput", 120.0, 40.0, 12.0),
           fast_spec("c-memory", 110.0, 10.0, 15.0)});
    CHECK(t.archive().size() == 3, "every measured arm is archived");
    auto occ = t.archive().occupant("c-memory");
    CHECK(occ.has_value() && occ->id == "c-memory", "loser c-memory retained");
    CHECK(occ->grade == EvidenceGrade::MeasuredCandidate, "measured grade recorded");

    /* Round two: the alternatives fail. Their archive cells must survive. */
    t.run({fast_spec("a-baseline", 100.0, 50.0, 10.0),
           failing_spec("b-throughput"), failing_spec("c-memory")});
    occ = t.archive().occupant("c-memory");
    CHECK(occ.has_value() && occ->id == "c-memory", "cell still occupied");
    CHECK(occ->grade == EvidenceGrade::MeasuredCandidate,
          "NODATA never displaces measured evidence");

    CHECK(t.trial_count("a-baseline") == 2, "trials accumulate across rounds");
    CHECK(t.trial_count("c-memory") == 2, "loser trials accumulate too");
    /* Every arm has two trials: deterministic tie-break is the smallest id. */
    CHECK(t.next_candidate() == std::string("a-baseline"),
          "round-robin tie-break is deterministic");
    return true;
}

/* (c) Extend keeps the parent and records lineage; the untried child is the
 * next round-robin candidate. */
bool test_extend_preserves_parent_and_records_lineage() {
    TournamentConfig cfg;
    cfg.max_parallel = 2;
    Tournament t(cfg);

    Hypothesis parent;
    parent.id = "p-base";
    parent.thesis = "base method";
    parent.mechanism = "measure";
    CHECK(t.add(parent), "parent registered");

    Hypothesis child;
    child.id = "c-extended";
    child.thesis = "base method plus a feature";
    child.mechanism = "measure extended";
    CHECK(t.extend("p-base", child), "extend accepted");

    const auto lineage = t.lineage("c-extended");
    CHECK(lineage.size() == 2 && lineage[0] == "p-base" && lineage[1] == "c-extended",
          "lineage is root..child");
    const auto parent_lineage = t.lineage("p-base");
    CHECK(parent_lineage.size() == 1 && parent_lineage[0] == "p-base", "parent is a root");
    const auto ids = t.hypothesis_ids();
    CHECK(ids.size() == 2 && ids[0] == "p-base" && ids[1] == "c-extended",
          "parent is preserved, not replaced");

    CHECK(!t.extend("p-base", child), "duplicate child id refused");
    Hypothesis contradictory;
    contradictory.id = "d-other";
    contradictory.parent_id = "not-the-parent";
    CHECK(!t.extend("p-base", contradictory), "contradictory lineage refused");
    Hypothesis orphan;
    orphan.id = "e-orphan";
    CHECK(!t.extend("missing-parent", orphan), "unknown parent refused");

    t.run({fast_spec("p-base", 100.0, 1.0, 1.0)});
    CHECK(t.trial_count("p-base") == 1, "parent ran once");
    CHECK(t.next_candidate() == std::string("c-extended"),
          "the untried extension is selected before replaying the parent");
    return true;
}

/* (d) A pre-registered kill line is evaluated and bound into the receipt. */
bool test_kill_line_is_preregistered_and_recorded() {
    TournamentConfig cfg;
    cfg.max_parallel = 2;
    Tournament t(cfg);

    Hypothesis base;
    base.id = "a-base";
    Hypothesis weak;
    weak.id = "b-weak";
    weak.kill_line = 0.50; // pre-registered: needs +50%, will only get +10%
    Hypothesis strong;
    strong.id = "c-strong";
    strong.kill_line = 0.05; // +20% clears it
    CHECK(t.add(base) && t.add(weak) && t.add(strong), "three arms registered");

    const auto results = t.run({fast_spec("a-base", 100.0, 50.0, 10.0),
                                fast_spec("b-weak", 110.0, 40.0, 9.0),
                                fast_spec("c-strong", 120.0, 30.0, 8.0)});
    CHECK(results.size() == 3, "three results");
    CHECK(results[1].killed, "weak arm is killed at its line");
    CHECK(results[1].kill_reason.rfind("KILLED_AT_LINE", 0) == 0, "typed kill reason");
    CHECK(!results[2].killed, "arm above its line is not killed");
    const auto killed = t.killed();
    CHECK(killed.size() == 1 && killed[0] == "b-weak", "killed set is exact");

    /* The kill line is part of the receipt identity. */
    Tournament same(cfg);
    Hypothesis weak_no_line;
    weak_no_line.id = "b-weak";
    Hypothesis strong_same;
    strong_same.id = "c-strong";
    strong_same.kill_line = 0.05;
    CHECK(same.add(base) && same.add(weak_no_line) && same.add(strong_same),
          "control arms registered");
    same.run({fast_spec("a-base", 100.0, 50.0, 10.0),
              fast_spec("b-weak", 110.0, 40.0, 9.0),
              fast_spec("c-strong", 120.0, 30.0, 8.0)});
    CHECK(same.killed().empty(), "no kill line means no kill");
    CHECK(same.receipt_sha256() != t.receipt_sha256(),
          "the pre-registered kill line changes the receipt");
    return true;
}

bool test_unified_experiment_receipt() {
    using cyber::experiment::ExperimentVerdict;
    using cyber::experiment::validate_experiment_receipt;

    TournamentConfig cfg;
    cfg.max_parallel = 1;
    Tournament t(cfg);
    Hypothesis base;
    base.id = "a-base";
    Hypothesis better;
    better.id = "b-better";
    CHECK(t.add(base) && t.add(better), "two arms registered");

    t.run({fast_spec("a-base", 100.0, 50.0, 10.0),
           fast_spec("b-better", 120.0, 40.0, 8.0)});
    const auto e = t.experiment_receipt();
    CHECK(e.baseline_id == "a-base", "the first measured arm is the baseline");
    CHECK(e.verdict == ExperimentVerdict::Held, "a clear winner is HELD");
    CHECK(e.ablations.size() == 2, "every arm is recorded as an ablation");
    CHECK(e.seeds.empty() && !e.seeds_nodata.empty(),
          "no seed registry is a typed NODATA, never a fake seed");
    CHECK(!e.payload_sha256.empty(), "the payload is sealed");

    const auto ok = validate_experiment_receipt(e);
    CHECK(ok.ok, "a tournament unified receipt validates");

    auto tampered = e;
    tampered.decision_rule = "accept the least-bad arm";
    const auto bad_rule = validate_experiment_receipt(tampered);
    CHECK(!bad_rule.ok && bad_rule.reason == "RED:preregistration-digest-mismatch",
          "a post-hoc decision-rule change is refused");

    auto no_control = e;
    no_control.baseline_id.clear();
    const auto bad_control = validate_experiment_receipt(no_control);
    CHECK(!bad_control.ok && bad_control.reason == "NODATA:matched-control-absent",
          "a missing control is refused");

    std::cout << "  experiment=" << e.experiment_id
              << " verdict=" << cyber::experiment::experiment_verdict_name(e.verdict)
              << " baseline=" << e.baseline_id
              << " ablations=" << e.ablations.size() << "\n";
    return true;
}

/* harness2 deterministic SHA-seeded blind IDs are order-invariant. */
bool test_assign_blind_ids_order_invariant() {
    const std::vector<std::string> ids_a{"alpha", "beta", "gamma", "delta", "epsilon"};
    const std::vector<std::string> ids_b{"epsilon", "gamma", "alpha", "delta", "beta"};

    const auto a = cyber::tour::assign_blind_ids(ids_a, "seed-42");
    const auto b = cyber::tour::assign_blind_ids(ids_b, "seed-42");
    CHECK(a.size() == 5 && b.size() == 5, "all five candidates assigned");
    for (std::size_t i = 0; i < a.size(); ++i) {
        CHECK(a[i].candidate_id == b[i].candidate_id, "same candidate at slot regardless of input order");
        CHECK(a[i].blind_id == b[i].blind_id, "same blind_id regardless of input order");
        CHECK(a[i].sort_key == b[i].sort_key, "same SHA sort key");
    }
    CHECK(a[0].blind_id == "A" && a[4].blind_id == "E", "slots labelled A..E");

    /* Different seed moves the blind assignment. */
    const auto c = cyber::tour::assign_blind_ids(ids_a, "seed-99");
    bool moved = false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].candidate_id != c[i].candidate_id) moved = true;
    }
    CHECK(moved, "different seed permutes blind ordering");

    /* >26 candidates roll over cleanly to AA. */
    std::vector<std::string> many;
    for (int i = 0; i < 28; ++i) many.push_back("cand-" + std::to_string(i));
    const auto m = cyber::tour::assign_blind_ids(many, "seed-many");
    CHECK(m.size() == 28 && m[25].blind_id == "Z" && m[26].blind_id == "AA",
          "rollover past Z produces AA");
    return true;
}

/* has_grade returns std::nullopt instead of coercing missing grades to 0. */
bool test_has_grade_strict_nullopt() {
    CHECK(!cyber::tour::has_grade(0, 0).has_value(), "0/0 is NODATA (nullopt)");
    CHECK(!cyber::tour::has_grade(-1, 5).has_value(), "negative passed is nullopt");
    CHECK(!cyber::tour::has_grade(6, 5).has_value(), "passed > total is nullopt");
    const auto g = cyber::tour::has_grade(3, 4);
    CHECK(g.has_value() && std::fabs(*g - 0.75) < 1e-12, "3/4 is 0.75");
    return true;
}

/* Propose-Probe-Compose INV/DOM pairing and deterministic commit order. */
bool test_propose_probe_compose_inv_dom() {
    using cyber::tour::CandidateProbe;
    using cyber::tour::PairRelation;
    const CandidateProbe p_fast{"cand-b", true, 120.0, 10.0, "inv-1"};
    const CandidateProbe p_slow{"cand-a", true, 100.0, 20.0, "inv-1"};
    const CandidateProbe p_inv {"cand-c", true, 120.0, 10.0, "inv-1"};
    const CandidateProbe p_trade{"cand-d", true, 130.0, 50.0, "inv-2"};

    const auto dom = cyber::tour::classify_candidate_pair(p_fast, p_slow);
    CHECK(dom.relation == PairRelation::Dominates, "p_fast DOM p_slow");
    CHECK(dom.commit_order_first == "cand-b", "dominant candidate commits first");

    const auto inv = cyber::tour::classify_candidate_pair(p_fast, p_inv);
    CHECK(inv.relation == PairRelation::Invariant, "equal metric & signature is INV");
    CHECK(inv.commit_order_first == "cand-b" && inv.commit_order_second == "cand-c",
          "INV breaks tie by ascending id");

    const auto trade = cyber::tour::classify_candidate_pair(p_fast, p_trade);
    CHECK(trade.relation == PairRelation::Incomparable, "Pareto trade-off is incomparable");

    const auto pairs_ab = cyber::tour::compose_propose_probe_pairs({p_fast, p_slow, p_inv});
    const auto pairs_ba = cyber::tour::compose_propose_probe_pairs({p_inv, p_slow, p_fast});
    CHECK(pairs_ab.size() == 3 && pairs_ab.size() == pairs_ba.size(), "3 unordered pairs");
    for (std::size_t i = 0; i < pairs_ab.size(); ++i) {
        CHECK(pairs_ab[i].pair_sha256 == pairs_ba[i].pair_sha256,
              "compose ordering and SHAs are input-order invariant");
    }
    return true;
}

/* small_language dual-denominator stats + CW_STEERING_STALE gate. */
bool test_dual_denominator_and_steering_gate() {
    using cyber::tour::TerminalClass;
    const std::vector<TerminalClass> outcomes{
        TerminalClass::Sealed,
        TerminalClass::Sealed,
        TerminalClass::Sealed,
        TerminalClass::GenuineFailure,
        TerminalClass::CandidateLostTournament,
        TerminalClass::RetryInProgress,
        TerminalClass::ReapedByRestart,
        TerminalClass::NoPrimaryTestBlocked,
    };
    const auto st = cyber::tour::compute_dual_denominator_stats(outcomes);
    CHECK(st.all_terminal == 8 && st.sealed == 3 && st.genuine_failure == 1, "counts exact");
    CHECK(st.raw_rate.has_value() && std::fabs(*st.raw_rate - 0.375) < 1e-12,
          "raw = 3 / 8 = 0.375");
    CHECK(st.quality_adjusted_rate.has_value() &&
              std::fabs(*st.quality_adjusted_rate - 0.75) < 1e-12,
          "quality_adjusted = 3 / (3 + 1) = 0.75 (neutral classes excluded)");

    const auto empty_st = cyber::tour::compute_dual_denominator_stats({});
    CHECK(!empty_st.raw_rate.has_value() && !empty_st.quality_adjusted_rate.has_value(),
          "empty outcomes produce nullopt, never 0");

    const auto neutral_only = cyber::tour::compute_dual_denominator_stats(
        {TerminalClass::ReapedByRestart, TerminalClass::RetryInProgress});
    CHECK(neutral_only.raw_rate.has_value() && *neutral_only.raw_rate == 0.0,
          "raw denominator includes neutral classes");
    CHECK(!neutral_only.quality_adjusted_rate.has_value(),
          "quality_adjusted denominator is nullopt when only neutral outcomes exist");

    /* CW_STEERING_STALE cut-wire. */
    const auto stale = cyber::tour::verify_brief_mutated("abc123", "abc123");
    CHECK(!stale.ok && stale.code == "CW_STEERING_STALE", "unchanged retry brief flagged stale");
    const auto missing = cyber::tour::verify_brief_mutated("", "abc123");
    CHECK(!missing.ok && missing.code == "NODATA:brief-sha-absent", "missing sha fails closed");
    const auto changed = cyber::tour::verify_brief_mutated("abc123", "def456");
    CHECK(changed.ok && changed.code == "OK", "mutated retry brief accepted");
    return true;
}

} // namespace

/* The selection bar carries typed provenance: the historical 2% is MODEL,
 * never a measured SESOI, and a calibration-required tournament accepts only
 * a receipt-bound measured policy. */
bool test_min_improvement_policy() {
    using cyber::tour::MinImprovementPolicy;
    using cyber::tour::MinImprovementSource;

    const TournamentConfig legacy;
    CHECK(legacy.min_improvement_policy.source == MinImprovementSource::ModelDefault,
          "default bar is MODEL-labelled");
    CHECK(!legacy.min_improvement_policy.measured(), "MODEL is not measured");
    CHECK(legacy.min_improvement_policy.describe().rfind("MODEL:", 0) == 0,
          "typed MODEL token");

    /* A caller-set numeric bar becomes OPERATOR-explicit, not silently MODEL. */
    {
        TournamentConfig cfg;
        cfg.min_improvement = 0.05;
        Tournament t(cfg);
        CHECK(t.min_improvement_policy().source ==
                  MinImprovementSource::OperatorExplicit,
              "numeric override is OPERATOR");
        CHECK(t.min_improvement_policy().value == 0.05, "operator value kept");
    }

    /* Requiring calibration refuses to select on the MODEL default. */
    {
        TournamentConfig cfg;
        cfg.require_calibrated_min_improvement = true;
        Tournament t(cfg);
        const auto res = t.run({fast_spec("a-baseline", 100.0, 50.0, 10.0),
                                fast_spec("b-better", 150.0, 40.0, 9.0)});
        CHECK(res.size() == 2, "two measured prototypes");
        CHECK(!t.winner().has_value(), "no winner on an uncalibrated bar");
        CHECK(t.selection_nodata().rfind(
                  "NODATA:min-improvement-uncalibrated:MODEL:", 0) == 0,
              "typed uncalibrated NODATA");
    }

    /* A measured, receipt-bound policy unlocks selection. */
    {
        TournamentConfig cfg;
        cfg.require_calibrated_min_improvement = true;
        cfg.min_improvement_policy = MinImprovementPolicy::calibrated(
            0.02, std::string(64, 'a'), "MEASURED:fixture");
        Tournament t(cfg);
        t.run({fast_spec("a-baseline", 100.0, 50.0, 10.0),
               fast_spec("b-better", 150.0, 40.0, 9.0)});
        const auto win = t.winner();
        CHECK(win.has_value() && *win == 1,
              "calibrated bar selects the measured winner");
    }

    /* ...but a calibrated bar is never a free pass for an equal arm. */
    {
        TournamentConfig cfg;
        cfg.require_calibrated_min_improvement = true;
        cfg.min_improvement_policy = MinImprovementPolicy::calibrated(
            0.02, std::string(64, 'a'), "MEASURED:fixture");
        Tournament t(cfg);
        t.run({fast_spec("a-baseline", 100.0, 50.0, 10.0),
               fast_spec("b-equal", 100.0, 40.0, 9.0)});
        CHECK(!t.winner().has_value(), "no winner without improvement");
        CHECK(t.selection_nodata() == "NODATA:no-improvement",
              "typed no-improvement");
    }

    /* A malformed receipt SHA is not measured evidence. */
    CHECK(!MinImprovementPolicy::calibrated(0.02, "not-a-sha", "x").measured(),
          "malformed receipt sha is not measured");
    CHECK(MinImprovementPolicy::unspecified().describe() ==
              "NODATA:min-improvement-unspecified",
          "unspecified is NODATA, never a silent 0.02");
    return true;
}

int main() {
    /* Plan 15 canonical cut-wire mode: the mutation harness rebuilds this
     * binary with the power guard disabled and runs exactly this keyed check.
     * Detected mutation => RED:<canonical-id> and exit 1 (the cut leg). */
    if (const char* cut = std::getenv("CYBER_CUTWIRE_CUT")) {
        if (std::string(cut) == "CW_M_UNPOWERED_BAR") {
            TournamentConfig cfg;
            cfg.max_parallel = 4;
            cfg.min_improvement = 0.02;
            cfg.min_pairs = 4;
            cfg.alpha = 0.05;
            Tournament t(cfg);
            const std::vector<double> marginal{101.0, 102.0, 100.5, 101.5,
                                               100.8, 101.2, 100.9, 101.1};
            /* Mean ~+3.5% but sd ~0.14: too noisy for 8 pairs to detect the MDE. */
            const std::vector<double> noisy{116.0, 90.0, 117.0, 91.0,
                                            116.0, 90.0, 117.0, 91.0};
            std::vector<PrototypeSpec> specs{
                sampled_spec("a-baseline", baseline_samples(), 50.0, 20.0),
                sampled_spec("b-noop", baseline_samples(), 40.0, 18.0),
                sampled_spec("c-marginal", marginal, 35.0, 12.0),
                sampled_spec("d-noisy", noisy, 33.0, 11.0),
            };
            t.run(specs);
            const auto win = t.winner(); /* selection populates the evidence */
            (void)win;
            const auto& ev = t.selection_evidence();
            const bool underpowered_typed =
                ev.size() == 4 && ev[3].verdict == "NODATA:insufficient-power" &&
                !ev[3].accepted;
            if (!underpowered_typed) {
                std::cout << "RED:CW_M_UNPOWERED_BAR:"
                          << (ev.size() == 4 ? ev[3].verdict : "evidence-size-mismatch")
                          << ":accepted=" << (ev.size() == 4 && ev[3].accepted ? 1 : 0)
                          << "\n";
                return 1;
            }
            std::cout << "CW_M_UNPOWERED_BAR: underpowered branch typed NODATA and "
                         "rejected\n";
            return 0;
        }
        std::cout << "NODATA:CW_CUT_UNKNOWN:" << cut << "\n";
        return 0;
    }

    run_test("pareto keeps both orthogonal winners; winner picks primary",
             test_pareto_keeps_both_and_winner_picks_primary);
    run_test("failing prototype does not block the others", test_failing_prototype_does_not_block);
    run_test("deadline cancels cleanly", test_deadline_cancels_cleanly);
    run_test("per-prototype timeout kills a hung sandbox", test_prototype_timeout);
    run_test("receipt determinism", test_receipt_determinism);
    run_test("no improvement => no winner", test_no_improvement_returns_no_winner);
    run_test("bounded concurrency reaches but never exceeds the limit",
             test_bounded_concurrency_reaches_limit);
    run_test("explicit SpawnSpec runs in a U01 worktree",
             test_explicit_spawn_spec_runs_in_u01_worktree);
    run_test("explicit SpawnSpec timeout SIGKILLs the process group",
             test_explicit_spawn_spec_timeout_sigkills_process_group);
    run_test("tied/regressed branches => no improvement",
             test_tied_and_regressed_branches_yield_no_improvement);
    run_test("legacy source/mechanism convention still spawns",
             test_legacy_source_mechanism_convention_still_spawns);
    run_test("TOST selects only the genuine speedup", test_tost_selects_only_genuine_speedup);
    run_test("TOST: no improvement => NODATA, never the least-bad",
             test_tost_no_improvement_never_least_bad);
    run_test("Holm correction controls decisions", test_holm_correction_controls_decisions);
    run_test("determinism is independent of completion order",
             test_determinism_independent_of_completion_order);
    run_test("MAP-Elites replaces only on strict grade dominance",
             test_map_elites_strict_grade_dominance);
    run_test("archive retains alternatives across rounds",
             test_archive_retains_alternatives_across_rounds);
    run_test("extend preserves the parent and records lineage",
             test_extend_preserves_parent_and_records_lineage);
    run_test("kill line is pre-registered and receipted",
             test_kill_line_is_preregistered_and_recorded);
    run_test("unified experiment receipt is emitted and validated",
             test_unified_experiment_receipt);
    run_test("worker spam succeeds under multithreaded load",
             test_spawn_spam_under_multithreaded_load);
    run_test("hung workers are process-group killed with bounded wall time",
             test_hang_spam_is_bounded_and_process_group_killed);
    run_test("assign_blind_ids is deterministic and input-order invariant",
             test_assign_blind_ids_order_invariant);
    run_test("has_grade returns strict nullopt instead of 0",
             test_has_grade_strict_nullopt);
    run_test("propose-probe-compose INV/DOM pairing and deterministic commit order",
             test_propose_probe_compose_inv_dom);
    run_test("dual-denominator stats and CW_STEERING_STALE gate",
             test_dual_denominator_and_steering_gate);
    run_test("min-improvement policy is typed and calibration-gated",
             test_min_improvement_policy);

    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
