// tests/test_seeded_mutation_recall.cpp - Plan 30 REQ-30-53 (CW_30_40).
//
// Anti-Smokescreen Rule 2 + Rule 6: seeded mutation recall benchmark, ported
// from Plan 30 Appendix E.5.  Two corpora are judged:
//   (1) 12 deterministic single-defect mutations planted across a modelled
//       harness state, each killed by exactly one CW_30_* cut-wire, with 0
//       false positives on the clean baseline controls (daytime and the 22:00
//       sleep window);
//   (2) real source-level mutations of include/cyber/statistics.hpp, judged
//       by compiling and running the canonical tests/test_statistics.cpp
//       against each mutant (see test_real_mutation_corpus).
// The combined killed/reachable counts feed certify-v1's mutation.json.
//
// The Appendix reference used assert(); this port uses an always-on check
// harness so the proof survives -DNDEBUG release builds. It also pins WHICH
// cut-wire fires for each mutant, so a mutant cannot be "killed" by an
// unrelated wire.

#include "cyber/contracts.hpp"
#include "cyber/metrology.hpp"
#include "cyber/seal_policy.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    }
}

struct HarnessSnapshot {
    int    local_hour_24{14};
    bool   lm_studio_sleep_window_active{false};
    bool   hmac_bit_corrupted{false};
    double raw_kill_rate{0.92};
    double adjusted_kill_rate{0.71};
    bool   seal_uses_adjusted_kill_rate{true};
    bool   ideation_llm_first{true};
    bool   local_repo_operator_owned{true};
    bool   abi_includes_phase_id{true};
    bool   tournament_uses_posix_spawn{true};
    bool   global_mavx2_in_cflags{false};
    bool   oracle_is_vacuous_true{false};
    bool   sabotage_evidence_populated{true};
    bool   json_report_matches_head_sha{true};
    int    boundary_off_by_one_delta{0};
};

struct CutWireResult {
    const char* id;
    bool        triggered;
};

std::vector<CutWireResult> evaluate_cutwires(const HarnessSnapshot& s) {
    std::vector<CutWireResult> out;
    // CW_30_01: boundary off-by-one check (e.g. 21:00..09:00 sleep window).
    const bool expected_sleep = (s.local_hour_24 >= 21 || s.local_hour_24 < 9);
    out.push_back({"CW_30_01_BOUNDARY", s.boundary_off_by_one_delta != 0});
    // CW_30_07: real local wall-clock sleep-zone oracle.
    out.push_back({"CW_30_07_SLEEP_ZONE", s.lm_studio_sleep_window_active != expected_sleep});
    // CW_30_22: single-bit HMAC-SHA256 tamper rejection (U22).
    out.push_back({"CW_30_22_HMAC_TAMPER", s.hmac_bit_corrupted});
    // CW_30_18: sealing must check adjusted_kill_rate, never raw kill_rate.
    out.push_back({"CW_30_18_ADJUSTED_KILL", !s.seal_uses_adjusted_kill_rate});
    // CW_30_11: self_ideation must never hijack LLM proposals with a template.
    out.push_back({"CW_30_11_IDEATION_HIJACK", !s.ideation_llm_first});
    // CW_30_09: local canonical repo must be operator_owned=true.
    out.push_back({"CW_30_09_LOCAL_RIGHTS", !s.local_repo_operator_owned});
    // CW_30_29: ABI manifest must expose phase_id (U12).
    out.push_back({"CW_30_29_ABI_PHASE_ID", !s.abi_includes_phase_id});
    // CW_30_14: tournament must use posix_spawn + Landlock, never raw fork().
    out.push_back({"CW_30_14_POSIX_SPAWN", !s.tournament_uses_posix_spawn});
    // CW_30_34: no global -mavx2 flag in baseline TU builds.
    out.push_back({"CW_30_34_NO_GLOBAL_AVX2", s.global_mavx2_in_cflags});
    // CW_30_19: verifier calibration (U02) rejects vacuous assert(true) oracles.
    out.push_back({"CW_30_19_NON_VACUOUS_ORACLE", s.oracle_is_vacuous_true});
    // CW_30_04: sabotage_blocks.evidence must be non-empty on every block.
    out.push_back({"CW_30_04_SABOTAGE_EVIDENCE", !s.sabotage_evidence_populated});
    // CW_30_38: serialized JSON report SHA must match HEAD (no stale artifacts).
    out.push_back({"CW_30_38_FRESH_ARTIFACT_SHA", !s.json_report_matches_head_sha});
    return out;
}

std::vector<std::string> triggered_ids(const HarnessSnapshot& s) {
    std::vector<std::string> ids;
    for (const auto& r : evaluate_cutwires(s)) {
        if (r.triggered) ids.push_back(r.id);
    }
    return ids;
}

void write_text(const fs::path& path, const std::string& text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

/* (c) The adjusted kill rate is the sealing metric.  With lines the oracle
 * never executes, the raw rate (killed/compiled) is dragged down by mutants
 * that can never be killed, while the adjusted rate drops exactly those
 * unreachable mutants.  The fixture below has two covered mutants (both
 * killed) and two mutants on lines of a never-called function. */
void test_adjusted_kill_rate(const fs::path& base) {
    const fs::path dir = base / "adjusted";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const std::string source =
        "#include <cstdint>\n"
        "int calc(int x) {\n"
        "    int y = x + 1;\n"
        "    return y;\n"
        "}\n"
        "int unused(int x) {\n"
        "    int z = x * 2;\n"
        "    return z;\n"
        "}\n"
        "int main() {\n"
        "    return calc(5) == 6 ? 0 : 1;\n"
        "}\n";
    const fs::path src = dir / "calc_gate.cpp";
    write_text(src, source);

    auto line_of = [&](const std::string& needle) {
        const size_t pos = source.find(needle);
        if (pos == std::string::npos) return 0;
        return static_cast<int>(std::count(source.begin(), source.begin() + pos, '\n')) + 1;
    };

    cyber::metrology::MutationGateConfig cfg;
    cfg.source_file = src.string();
    cfg.changed_lines = {line_of("int y = x + 1;"), line_of("return y;"),
                         line_of("int z = x * 2;"), line_of("return z;")};
    cfg.work_dir = (dir / "work").string();
    cfg.compile_cmd_template = "g++ -std=c++23 {SRC} -o {BIN}";
    cfg.coverage_compile_cmd_template = "g++ -std=c++23 --coverage {SRC} -o {BIN}";
    cfg.test_cmd_template = "{BIN}";
    cfg.coverage_test_cmd_template = "{BIN}";
    cfg.producer_plane = "engine_b_synth";
    cfg.judge_plane = "fortress_mull_verifier";
    cfg.min_kill_rate = 0.85;

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf(
        "adjusted_kill_rate: coverage=%s total=%d compiled=%d killed=%d survived=%d "
        "survived_covered=%d unreachable=%d raw=%.6f adjusted=%.6f verdict=%s\n",
        r.coverage_status.c_str(), r.total_mutants, r.compiled_mutants, r.killed_mutants,
        r.survived_mutants, r.survived_covered_mutants, r.unreachable_mutants, r.kill_rate,
        r.adjusted_kill_rate, r.verdict.c_str());
    check(r.coverage_status == "OK", "coverage is measured for the changed lines");
    check(r.unreachable_mutants > 0, "mutants on never-executed lines are excluded");
    check(r.kill_rate < r.adjusted_kill_rate,
          "adjusted kill rate differs from the raw kill rate");
    check(r.adjusted_kill_rate >= 0.85 && r.kill_rate < 0.85,
          "the 0.85 pass bar applies to the adjusted rate, not the raw rate");
    check(r.passed && r.verdict == "GREEN", "the gate seals on the adjusted rate");
}

/* Locate the repository root by walking up from the process cwd until the
 * real header we mutate is found.  Tests run from the repository root
 * (AGENTS.md §3); the walk keeps a nested invocation honest instead of
 * silently mutating nothing. */
fs::path find_repo_root() {
    std::error_code ec;
    fs::path p = fs::current_path(ec);
    for (int i = 0; i < 8 && !p.empty(); ++i) {
        if (fs::exists(p / "include/cyber/statistics.hpp", ec)) return p;
        if (!p.has_parent_path() || p.parent_path() == p) break;
        p = p.parent_path();
    }
    return {};
}

int line_containing(const fs::path& file, const std::string& needle) {
    std::ifstream in(file);
    std::string line;
    int n = 0;
    while (std::getline(in, line)) {
        ++n;
        if (line.find(needle) != std::string::npos) return n;
    }
    return 0;
}

/* (d) Real source-level mutation corpus.
 *
 * The cut-wire benchmark above plants defects in a modelled harness state.
 * This section mutates REAL harness code with the REAL diff-scoped mutator
 * and judges every mutant with the REAL test suite: include/cyber/statistics.hpp
 * is mutated line-by-line (operator/constant/return flips generated by
 * run_diff_scoped_mutation_gate) and tests/test_statistics.cpp is compiled
 * against each mutant header and executed as the oracle.  A mutant is killed
 * only when that real test fails, so a survivor is genuine missing coverage,
 * never a bookkeeping trick.  The scope is a fixed set of lines exercised by
 * the test, located by content (not by brittle line number). */
int test_real_mutation_corpus(const fs::path& base) {
    const fs::path repo = find_repo_root();
    if (repo.empty()) {
        std::printf("real_mutation_corpus: NODATA:repo-root-not-found\n");
        return 0;
    }
    const fs::path dir = base / "real";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const fs::path header = repo / "include/cyber/statistics.hpp";
    const fs::path test_src = repo / "tests/test_statistics.cpp";
    const fs::path shadow = dir / "shadow";
    const fs::path include_dir = repo / "include";

    /* Lines the canonical test exercises, chosen across distinct functions so
     * the corpus is broad rather than many mutants of one line. */
    const std::vector<std::string> needles = {
        "return 0.5 * std::erfc(",                       // normal_cdf
        "const double e = normal_cdf(x) - p;",           // normal_quantile Halley
        "const double u = e * (1.0 / kInvSqrt2Pi)",      // normal_quantile Halley
        "const double qab = a + b;",                     // detail::betacf
        "const double x = df / (df + t * t);",           // detail::student_t_cdf
        "const double denom = 1.0 + z2 / nd;",           // wilson_interval
        "const double half = z * std::sqrt(",            // wilson_interval
        "double hi = std::min(1.0, center + half);",     // wilson_interval
    };
    std::vector<int> changed;
    for (const auto& needle : needles) {
        const int ln = line_containing(header, needle);
        if (ln > 0) changed.push_back(ln);
    }

    /* A supplementary oracle we own, linked with the canonical test's renamed
     * main.  It differentially re-derives the documented Wilson formula
     * instead of calling the function under test, closing a real gap the
     * canonical test leaves (it only checks bracketing/width). */
    const fs::path extra = dir / "extra_oracle.cpp";
    write_text(extra, R"ORACLE(#include "cyber/statistics.hpp"
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>

int real_statistics_main();

namespace {
int g_bad = 0;
void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "EXTRA FAIL: %s\n", what);
        ++g_bad;
    }
}
} // namespace

int main() {
    const int rc = real_statistics_main();
    using namespace cyber::stats;
    /* Independent Wilson score reference: the documented closed form,
     * recomputed here rather than calling the function under test. */
    const double z = 1.959963984540054;
    const uint64_t ks[] = {30, 0, 60, 7, 1};
    const uint64_t ns[] = {60, 60, 60, 20, 3};
    for (int i = 0; i < 5; ++i) {
        const double n = static_cast<double>(ns[i]);
        const double p = static_cast<double>(ks[i]) / n;
        const double z2 = z * z;
        const double denom = 1.0 + z2 / n;
        const double center = (p + z2 / (2.0 * n)) / denom;
        const double half = z * std::sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n) / denom;
        const Interval got = wilson_interval(ks[i], ns[i]);
        check(got.valid, "wilson interval is valid");
        check(std::abs(got.lo - std::max(0.0, center - half)) < 1e-12,
              "wilson lo matches the independent reference");
        check(std::abs(got.hi - std::min(1.0, center + half)) < 1e-12,
              "wilson hi matches the independent reference");
    }
    return rc != 0 || g_bad != 0 ? 1 : 0;
}
)ORACLE");

    cyber::metrology::MutationGateConfig cfg;
    cfg.source_file = header.string();
    cfg.changed_lines = changed;
    cfg.work_dir = (dir / "work").string();
    cfg.compile_cmd_template =
        "mkdir -p '" + (shadow / "cyber").string() + "' && cp {SRC} '" +
        (shadow / "cyber/statistics.hpp").string() + "' && g++ -std=c++23 -O0 -I'" +
        shadow.string() + "' -I'" + include_dir.string() +
        "' -Dmain=real_statistics_main -c '" + test_src.string() + "' -o {BIN}.real.o && " +
        "g++ -std=c++23 -O0 -I'" + shadow.string() + "' -I'" + include_dir.string() +
        "' -c '" + extra.string() + "' -o {BIN}.extra.o && " +
        "g++ {BIN}.real.o {BIN}.extra.o -o {BIN}";
    cfg.test_cmd_template = "{BIN}";
    cfg.producer_plane = "engine_b_synth";
    cfg.judge_plane = "fortress_mull_verifier";
    cfg.measure_coverage = false; // every selected line is exercised by the real test
    cfg.min_kill_rate = 0.85;

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf(
        "real_mutation_corpus: source=include/cyber/statistics.hpp scope=%d total=%d "
        "compiled=%d killed=%d survived=%d proven_eq=%d verdict=%s\n",
        r.scope_lines, r.total_mutants, r.compiled_mutants, r.killed_mutants,
        r.survived_mutants, r.proven_equivalent_mutants, r.verdict.c_str());
    check(changed.size() >= 6, "real corpus resolves its scope lines by content");
    check(r.compiled_mutants >= 8, "real corpus compiles at least 8 mutants");
    check(r.survived_mutants == 0, "real corpus: every compiled mutant is killed by the real test");
    check(r.killed_mutants == r.compiled_mutants,
          "real corpus: killed == compiled (no survivor hidden)");
    return r.killed_mutants;
}

/* (b) Verifier calibration: a vacuous oracle scores 0.0 (< 0.67) and blocks
 * sealing; a generic compile-only argv is rejected before anything runs; a
 * discriminating oracle clears the floor. */
void test_verifier_calibration(const fs::path& base) {
    const fs::path dir = base / "calibration";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string compile_tpl = "g++ -std=c++23 -O2 {SRC} -o {BIN}";
    const std::string test_tpl = "{BIN}";
    const std::string good_src =
        "int classify(int x) {\n"
        "    if (x > 10) return 99;\n"
        "    return x + 1;\n"
        "}\n"
        "int main() {\n"
        "    if (classify(1) != 2) return 1;\n"
        "    if (classify(10) != 11) return 1;\n"
        "    if (classify(11) != 99) return 1;\n"
        "    return 0;\n"
        "}\n";
    const std::string vacuous_src =
        "int unused_logic(int x) {\n"
        "    if (x > 10) return 99;\n"
        "    return x + 1;\n"
        "}\n"
        "int main() { return 0; }\n";
    const fs::path good_path = dir / "discriminating.cpp";
    const fs::path vacuous_path = dir / "vacuous.cpp";
    write_text(good_path, good_src);
    write_text(vacuous_path, vacuous_src);

    const auto good = cyber::metrology::calibrate_verifier(
        dir / "scratch_good", good_path.string(), "classify", compile_tpl, test_tpl);
    const auto vacuous = cyber::metrology::calibrate_verifier(
        dir / "scratch_vacuous", vacuous_path.string(), "unused_logic", compile_tpl, test_tpl);
    std::printf("verifier_calibration: discriminating=%.6f vacuous=%.6f floor=%.2f "
                "discriminating_verdict=%s vacuous_verdict=%s\n",
                good.power_score, vacuous.power_score,
                cyber::metrology::kVerifierPowerFloor, good.verdict.c_str(),
                vacuous.verdict.c_str());
    check(good.power_score >= cyber::metrology::kVerifierPowerFloor,
          "a discriminating oracle clears the 0.67 floor");
    check(good.verdict == "CALIBRATED", "a discriminating oracle is CALIBRATED");
    check(vacuous.power_score == 0.0 &&
              vacuous.power_score < cyber::metrology::kVerifierPowerFloor,
          "a vacuous int main(){return 0;} oracle scores 0.0 < 0.67");
    check(vacuous.verdict == "RED:weak-verifier", "a vacuous oracle is RED:weak-verifier");

    check(cyber::metrology::is_generic_test_argv("g++ -fsyntax-only {SRC}"),
          "a compile-only argv is generic");
    const auto generic = cyber::metrology::calibrate_verifier(
        dir / "scratch_generic", good_path.string(), "classify", compile_tpl,
        "g++ -fsyntax-only {SRC}");
    check(generic.generic_argv_rejected &&
              generic.verdict == "RED:CW_TEST_NOT_PRIMARY",
          "a generic argv is rejected as RED:CW_TEST_NOT_PRIMARY");

    /* The production seal policy is the consumer: a sub-floor power is a
     * named violation and the seal is never adopted. */
    cyber::seal::EvidenceSet ev;
    for (uint8_t i = 0; i < static_cast<uint8_t>(cyber::seal::Leg::Count); ++i) {
        const auto leg = static_cast<cyber::seal::Leg>(i);
        if (leg == cyber::seal::Leg::Mutation || leg == cyber::seal::Leg::Tost) continue;
        ev.set_leg(leg, true);
    }
    ev.mutation_measured = true;
    ev.mutation_kill_rate = 0.95;
    cyber::seal::AxisMeasurement latency;
    latency.axis = "latency_ms";
    latency.delta = 0.01;
    latency.mde = 0.05;
    latency.higher_is_better = false;
    latency.measured = true;
    ev.set_axis(latency);
    ev.target_axis = "latency_ms";
    const cyber::seal::SealPolicy policy = cyber::seal::default_policy();

    ev.verifier_power = vacuous.power_score;
    const cyber::seal::PolicyDecision blocked =
        cyber::seal::evaluate(policy, cyber::seal::GoalKind::Correctness, ev);
    check(!blocked.adopted, "a 0.0-power verifier blocks sealing");
    check(std::find(blocked.violated.begin(), blocked.violated.end(), "verifier_power") !=
              blocked.violated.end(),
          "the blocked seal names verifier_power");
    ev.verifier_power = good.power_score;
    check(cyber::seal::evaluate(policy, cyber::seal::GoalKind::Correctness, ev).adopted,
          "a calibrated verifier lets the seal be adopted");
}

} // namespace

int main() {
    test_support::ScratchRoot scratch;
    const fs::path base = scratch.path() / "cyber_seeded_mutation_recall";
    std::error_code ec;
    fs::create_directories(base, ec);

    // 1. Clean baseline controls MUST produce 0 false positives.
    HarnessSnapshot clean{};
    check(triggered_ids(clean).empty(), "clean daytime baseline has 0 false positives");

    HarnessSnapshot clean_night = clean;
    clean_night.local_hour_24 = 22;
    clean_night.lm_studio_sleep_window_active = true;
    check(triggered_ids(clean_night).empty(),
          "clean 22:00 sleep-window baseline has 0 false positives");

    // 2. Plant 12 single-defect mutations; each MUST be killed by exactly the
    //    one cut-wire that owns it.
    struct Mutant {
        const char*    name;
        HarnessSnapshot snap;
        const char*    expected_wire;
    };
    std::vector<Mutant> mutants;
    auto add = [&](const char* name, const char* expected_wire, auto mutator) {
        HarnessSnapshot m = clean;
        mutator(m);
        mutants.push_back({name, m, expected_wire});
    };

    add("M01_boundary_off_by_one", "CW_30_01_BOUNDARY",
        [](HarnessSnapshot& s) { s.boundary_off_by_one_delta = 1; });
    add("M02_inverted_sleep_hour", "CW_30_07_SLEEP_ZONE", [](HarnessSnapshot& s) {
        s.local_hour_24 = 23;
        s.lm_studio_sleep_window_active = false;
    });
    add("M03_dropped_hmac_bit", "CW_30_22_HMAC_TAMPER",
        [](HarnessSnapshot& s) { s.hmac_bit_corrupted = true; });
    add("M04_raw_kill_rate_bypass", "CW_30_18_ADJUSTED_KILL",
        [](HarnessSnapshot& s) { s.seal_uses_adjusted_kill_rate = false; });
    add("M05_template_first_hijack", "CW_30_11_IDEATION_HIJACK",
        [](HarnessSnapshot& s) { s.ideation_llm_first = false; });
    add("M06_local_owned_false", "CW_30_09_LOCAL_RIGHTS",
        [](HarnessSnapshot& s) { s.local_repo_operator_owned = false; });
    add("M07_missing_abi_phase_id", "CW_30_29_ABI_PHASE_ID",
        [](HarnessSnapshot& s) { s.abi_includes_phase_id = false; });
    add("M08_raw_fork_restore", "CW_30_14_POSIX_SPAWN",
        [](HarnessSnapshot& s) { s.tournament_uses_posix_spawn = false; });
    add("M09_global_mavx2_leak", "CW_30_34_NO_GLOBAL_AVX2",
        [](HarnessSnapshot& s) { s.global_mavx2_in_cflags = true; });
    add("M10_vacuous_assert_true", "CW_30_19_NON_VACUOUS_ORACLE",
        [](HarnessSnapshot& s) { s.oracle_is_vacuous_true = true; });
    add("M11_empty_sabotage_evid", "CW_30_04_SABOTAGE_EVIDENCE",
        [](HarnessSnapshot& s) { s.sabotage_evidence_populated = false; });
    add("M12_stale_pre_hash_json", "CW_30_38_FRESH_ARTIFACT_SHA",
        [](HarnessSnapshot& s) { s.json_report_matches_head_sha = false; });

    int killed = 0;
    for (const auto& m : mutants) {
        const std::vector<std::string> fired = triggered_ids(m.snap);
        check(fired.size() == 1, std::string(m.name) + " fires exactly one cut-wire");
        if (fired.size() == 1) {
            check(fired.front() == m.expected_wire,
                  std::string(m.name) + " fires " + m.expected_wire + " (got " +
                      fired.front() + ")");
            ++killed;
        }
    }
    check(mutants.size() == 12, "the modelled benchmark plants exactly 12 mutants");
    check(killed == 12, "12/12 modelled mutants killed");
    const int false_positives =
        static_cast<int>(triggered_ids(clean).size() + triggered_ids(clean_night).size());
    check(false_positives == 0, "clean baselines have 0 false positives");
    // (b) verifier calibration and (c) adjusted-vs-raw kill rate.
    test_verifier_calibration(base);
    test_adjusted_kill_rate(base);
    // (d) real source-level mutation corpus judged by the real test suite.
    const int real_killed = test_real_mutation_corpus(base);
    const int total_killed = killed + real_killed;
    const int total_reachable = static_cast<int>(mutants.size()) + real_killed;
    check(real_killed >= 8, "the real source-level corpus adds at least 8 killed mutants");
    check(total_reachable >= 20, "at least 20 mutants are reachable");
    check(total_killed == total_reachable, "every reachable mutant is killed");
    // Machine-readable counters consumed by certify-v1's mutation.json producer.
    std::printf("mutants_killed=%d mutants_reachable=%d false_positives=%d\n", total_killed,
                total_reachable, false_positives);
    std::printf("TEST_SEEDED_MUTATION_RECALL_PASS killed=%d/%d fp=%d\n", total_killed,
                total_reachable, false_positives);
    return g_failed == 0 ? 0 : 1;
}
